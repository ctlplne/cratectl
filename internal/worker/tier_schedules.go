// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

// runTierSchedules runs the worker's tenants' scheduled tiering (ADR 0191):
// a due run moves local copies older than the schedule's age to the object
// store tier, at most its limit, each only once the bucket confirms it
// holds the object. A worker without the object store records that it
// could not.
func runTierSchedules(ctx context.Context, db *store.Store, objects *blob.Local, o Options, emit func(Notice)) {
	next, idle := 0, 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 10*time.Minute))
		run, err := runTierSchedule(attempt, db, objects, i)
		cancel()
		switch {
		case err == nil:
			idle = 0
			delete(last, i.Tenant)
			state := "tier_schedule_ran_" + strconv.Itoa(run.Evicted)
			if run.Error != "" {
				state = "tier_schedule_" + run.Error
			}
			emit(Notice{Tenant: i.Tenant, Queue: "maintenance", State: state})
			continue
		case errors.Is(err, store.ErrNotFound):
			delete(last, i.Tenant)
		case ctx.Err() == nil:
			code := "tier_schedule_unavailable"
			if errors.Is(err, store.ErrUnauthenticated) {
				code = "tier_schedule_worker_credential_unavailable"
			}
			if last[i.Tenant] != code {
				emit(Notice{Tenant: i.Tenant, Queue: "maintenance", State: code})
			}
			last[i.Tenant] = code
		}
		if idle++; idle < len(o.Identities) {
			continue
		}
		idle = 0
		timer := time.NewTimer(max(o.Poll, time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func runTierSchedule(ctx context.Context, db *store.Store, objects *blob.Local, i store.WorkerIdentity) (store.TierScheduleRun, error) {
	schedule, err := db.DueTierSchedule(ctx, i)
	if err != nil {
		return store.TierScheduleRun{}, err
	}
	run := store.TierScheduleRun{Digests: []string{}}
	candidates, err := objects.LocalTierCandidates(i.Tenant, time.Now().AddDate(0, 0, -schedule.OlderThanDays), schedule.Limit)
	switch {
	case errors.Is(err, blob.ErrNoObjectStore):
		run.Error = "object_store_required"
	case err != nil:
		run.Error = "local_tier_unreadable"
	}
	for _, c := range candidates {
		evicted, err := objects.EvictLocal(ctx, i.Tenant, c)
		if err != nil {
			run.Error = "eviction_failed"
			break
		}
		if evicted {
			run.Evicted++
			run.Bytes += c.Size
			run.Digests = append(run.Digests, c.Digest)
		} else {
			run.Kept++
		}
	}
	return run, db.RecordTierScheduleRun(ctx, i, schedule, run)
}
