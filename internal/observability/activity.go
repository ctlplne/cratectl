// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The label values of the series below are fixed (ADR 0241); a value outside
// them is reported as "other" where one exists, and never as itself.
var (
	cacheAnswers    = [...]string{"hit", "stale", "revalidated", "filled", "absent_remembered", "absent", "withheld", "failed"}
	withheldReasons = [...]string{"denied", "review_required", "signature", "checksum_authority", "release"}
	damageFindings  = [...]string{"missing", "corrupt", "inconsistent"}
)

// RegistryActivity is what one registry process did and how its slots are
// divided. It names no tenant.
type RegistryActivity struct {
	// Cache counts proxied paths by how they were answered.
	Cache map[string]uint64
	// Tenants hold transfer slots now, LargestShare of them the busiest one.
	Tenants, LargestShare int
	// ShareLimited counts requests refused although slots were free, because
	// their tenant had its share.
	ShareLimited uint64
	// FillsInUse of FillCapacity upstream fetch slots are taken.
	FillsInUse, FillCapacity int
	// StorageFree of the StorageTotal bytes on the disk of the objects are free,
	// and publications leave StorageReserve of them. The total is 0 where the
	// disk could not be asked.
	StorageFree, StorageTotal, StorageReserve int64
}

// SetRegistryActivity adds the process's cache and share series.
func (m *Metrics) SetRegistryActivity(read func() RegistryActivity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.registry = read
}

// RecoveryHealth is the installation's damage and unfinished recovery across
// tenants. It names no tenant.
type RecoveryHealth struct {
	Damaged                                              map[string]int64
	SchedulesBlocked, SchedulesOverdue                   int64
	Failed                                               map[string]int64
	JobsAbandoned, RetrievalsAbandoned, UploadsAbandoned int64
}

// RecoveryHealthReader reads the recovery state.
type RecoveryHealthReader func(context.Context) (RecoveryHealth, error)

// SetRecoveryHealth adds storage integrity and recovery to the series.
func (m *Metrics) SetRecoveryHealth(read RecoveryHealthReader) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recovery = read
}

// recoveryHealth reads the state within five seconds, as operationsHealth does.
func (m *Metrics) recoveryHealth() (h RecoveryHealth, configured, readable bool) {
	m.mu.Lock()
	read := m.recovery
	m.mu.Unlock()
	if read == nil {
		return h, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, err := read(ctx)
	return h, true, err == nil
}

// series is one metric with at most one label.
type series struct {
	name, help, unit, label string
	counter                 bool
	points                  []point
}

type point struct {
	label string
	value uint64
}

func one[T int | int64 | uint64](value T) []point { return []point{{value: uint64(max(value, 0))}} }

func (m *Metrics) activitySeries() []series {
	m.mu.Lock()
	withheld, read := m.withheld, m.registry
	m.mu.Unlock()
	refusals := make([]point, len(withheldReasons))
	for n, reason := range withheldReasons {
		refusals[n] = point{reason, withheld[n]}
	}
	out := []series{{"policy_withheld_total", "Responses that withheld content because of policy, by reason.", "{response}", "reason", true, refusals}}
	if read == nil {
		return out
	}
	a := read()
	answers := make([]point, len(cacheAnswers))
	for n, answer := range cacheAnswers {
		answers[n] = point{answer, a.Cache[answer]}
	}
	if a.StorageTotal > 0 {
		out = append(out,
			series{"storage_free_bytes", "Free space on the disk of the stored objects.", "By", "", false, one(a.StorageFree)},
			series{"storage_total_bytes", "Size of the disk of the stored objects.", "By", "", false, one(a.StorageTotal)},
			series{"storage_reserve_bytes", "Free space below which publications are refused.", "By", "", false, one(a.StorageReserve)})
	}
	return append(out,
		series{"cache_answers_total", "Proxied paths by how they were answered.", "{path}", "answer", true, answers},
		series{"transfer_tenants", "Tenants holding transfer slots.", "{tenant}", "", false, one(a.Tenants)},
		series{"transfer_largest_share", "Transfer slots held by the tenant that holds the most.", "{request}", "", false, one(a.LargestShare)},
		series{"transfer_share_limited_total", "Requests refused although slots were free, because their tenant had its share.", "{request}", "", true, one(a.ShareLimited)},
		series{"fills_in_flight", "Upstream fetches in progress.", "{fetch}", "", false, one(a.FillsInUse)},
		series{"fill_capacity", "Configured upstream fetch slots.", "{fetch}", "", false, one(a.FillCapacity)})
}

func recoverySeries(h RecoveryHealth) []series {
	damaged := make([]point, len(damageFindings))
	for n, finding := range damageFindings {
		damaged[n] = point{finding, uint64(max(h.Damaged[finding], 0))}
	}
	counts := map[string]int64{}
	for queue, n := range h.Failed {
		if !slices.Contains(healthQueues, queue) {
			queue = "other"
		}
		counts[queue] += n
	}
	failed := make([]point, len(healthQueues))
	for n, queue := range healthQueues {
		failed[n] = point{queue, uint64(max(counts[queue], 0))}
	}
	return []series{
		{"storage_damaged", "Listed objects whose latest integrity check did not verify them, by finding.", "{object}", "finding", false, damaged},
		{"integrity_schedules_blocked", "Recurring integrity checks that stopped after an error.", "{schedule}", "", false, one(h.SchedulesBlocked)},
		{"integrity_schedules_overdue", "Recurring integrity checks more than one interval late.", "{schedule}", "", false, one(h.SchedulesOverdue)},
		{"jobs_failed", "Jobs that ended without success and were not redriven, by queue.", "{job}", "queue", false, failed},
		{"jobs_abandoned", "Running jobs whose worker let its lease end.", "{job}", "", false, one(h.JobsAbandoned)},
		{"retrievals_abandoned", "Upstream fetches whose process let its lease end.", "{fetch}", "", false, one(h.RetrievalsAbandoned)},
		{"uploads_abandoned", "Upload sessions or operations past their time and not yet reconciled.", "{upload}", "", false, one(h.UploadsAbandoned)},
	}
}

// writeSeries writes the series in Prometheus's text format.
func writeSeries(body *strings.Builder, all []series) {
	for _, s := range all {
		kind := "gauge"
		if s.counter {
			kind = "counter"
		}
		fmt.Fprintf(body, "# HELP cratectl_%s %s\n# TYPE cratectl_%s %s\n", s.name, s.help, s.name, kind)
		for _, p := range s.points {
			if s.label == "" {
				fmt.Fprintf(body, "cratectl_%s %d\n", s.name, p.value)
				continue
			}
			fmt.Fprintf(body, "cratectl_%s{%s=%q} %d\n", s.name, s.label, p.label, p.value)
		}
	}
}
