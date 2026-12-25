// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

type Notice struct {
	Tenant     string `json:"tenant"`
	Queue      string `json:"queue"`
	Job        string `json:"job,omitempty"`
	Generation int64  `json:"generation,omitempty"`
	State      string `json:"state"`
}
type Options struct {
	Name                                   string
	Identities                             []store.WorkerIdentity
	EventConcurrency, IntegrityConcurrency int
	MaintenanceConcurrency                 int
	// StorageConcurrency bounds the sweeps, inventories, repairs and
	// reclamations of storage, and DeliveryConcurrency the notifications in
	// delivery; 0 means 1.
	StorageConcurrency                            int
	DeliveryConcurrency                           int
	Lease, Poll, Timeout                          time.Duration
	MaxObjectBytes, MaxEventBytes, BytesPerSecond int64
	Notice                                        func(Notice)
	// Replicate runs one scheduled replication pass as the given identity
	// and returns its outcome (ADR 0109). Nil disables scheduled passes.
	Replicate func(ctx context.Context, i store.Identity, repo string) (string, error)
	// Deliver makes one notification delivery attempt (ADR 0159) and
	// returns succeeded, retry or failed with a code. Nil leaves
	// notification jobs to retry.
	Deliver func(ctx context.Context, tenant string, payload json.RawMessage) (string, string)
}

func (o Options) Validate() error {
	if o.MaintenanceConcurrency < 1 || o.MaintenanceConcurrency > 256 || o.DeliveryConcurrency < 0 || o.DeliveryConcurrency > 256 || o.StorageConcurrency < 0 || o.StorageConcurrency > 256 {
		return store.ErrConflict
	}
	if !store.Name.MatchString(o.Name) || len(o.Identities) == 0 || o.EventConcurrency < 1 || o.EventConcurrency > 256 || o.IntegrityConcurrency < 1 || o.IntegrityConcurrency > 256 || o.Lease < time.Second || o.Lease > 5*time.Minute || o.Poll < 10*time.Millisecond || o.Poll > time.Minute || o.Timeout < time.Second || o.Timeout > 24*time.Hour || o.MaxObjectBytes < 1 || o.MaxObjectBytes >= 1<<62 || o.MaxEventBytes < 1 || o.MaxEventBytes > 1<<30 || o.BytesPerSecond < 0 {
		return store.ErrConflict
	}
	seen := map[string]bool{}
	for _, i := range o.Identities {
		if !store.Name.MatchString(i.Tenant) || !store.Name.MatchString(i.Actor) || i.CredentialHash == "" || seen[i.Tenant] {
			return store.ErrConflict
		}
		seen[i.Tenant] = true
	}
	return nil
}

// A lane is a group of slots that take jobs of one kind of work, one tenant
// after the other. When a worker serves several tenants, the last free slot of
// a lane goes only to a tenant that holds none of the lane's slots, so one
// tenant's slow jobs do not keep the others waiting.
type lane struct {
	mu      sync.Mutex
	next    int
	slots   int
	idle    time.Duration
	running map[string]int
	// asked holds when a tenant that had no job may be asked again, so more
	// slots do not ask more often.
	asked  map[string]time.Time
	errors map[string]string
}

// take returns the next tenant that may use a slot, and holds one for it.
func (l *lane) take(identities []store.WorkerIdentity) (store.WorkerIdentity, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := identities[l.next]
	l.next = (l.next + 1) % len(identities)
	if len(identities) > 1 && l.slots > 1 && l.running[i.Tenant] >= l.slots-1 || time.Now().Before(l.asked[i.Tenant]) {
		return i, false
	}
	l.running[i.Tenant]++
	return i, true
}

// leave gives the tenant's slot back. empty tells that it had no job.
func (l *lane) leave(tenant string, empty bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running[tenant]--
	if empty {
		l.asked[tenant] = time.Now().Add(l.idle)
	}
}

func Run(ctx context.Context, db *store.Store, objects *blob.Local, o Options) error {
	if e := o.Validate(); e != nil {
		return e
	}
	var notices sync.Mutex
	emit := func(n Notice) {
		if o.Notice != nil {
			notices.Lock()
			o.Notice(n)
			notices.Unlock()
		}
	}
	var all sync.WaitGroup
	checkpoints := newJournalCheckpoints(o)
	all.Add(1)
	go func() { defer all.Done(); checkpoints.run(ctx, db, objects, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runIntegritySchedules(ctx, db, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runRetentionSchedules(ctx, db, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runGoExportExpiry(ctx, db, o, emit) }()
	if o.Replicate != nil {
		all.Add(1)
		go func() { defer all.Done(); runReplicationSchedules(ctx, db, o, emit) }()
	}
	all.Add(1)
	go func() { defer all.Done(); runGoExportSetExpiry(ctx, db, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runScheduledEvaluations(ctx, db, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runPurgeSchedules(ctx, db, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runCASReclaimSchedules(ctx, db, objects, o, emit) }()
	all.Add(1)
	go func() { defer all.Done(); runTierSchedules(ctx, db, objects, o, emit) }()
	lanes := []struct {
		name  string
		slots int
		idle  time.Duration
	}{
		{store.ProjectionLane, o.EventConcurrency, o.Poll},
		{store.DeliveryLane, max(1, o.DeliveryConcurrency), max(o.Poll, time.Second)},
		{store.VerificationLane, o.IntegrityConcurrency, o.Poll},
		{store.StorageLane, max(1, o.StorageConcurrency), max(o.Poll, time.Second)},
		{"maintenance", o.MaintenanceConcurrency, o.Poll},
	}
	for _, l := range lanes {
		lane := &lane{slots: l.slots, idle: l.idle, running: map[string]int{}, asked: map[string]time.Time{}, errors: map[string]string{}}
		for range l.slots {
			all.Add(1)
			go func() {
				defer all.Done()
				for ctx.Err() == nil {
					claimed := false
					for attempt := 0; attempt < len(o.Identities) && ctx.Err() == nil; attempt++ {
						i, free := lane.take(o.Identities)
						if !free {
							continue
						}
						job, e := db.ClaimJob(ctx, i, l.name, o.Name, o.Lease)
						if e != nil {
							lane.leave(i.Tenant, true)
							if !errors.Is(e, store.ErrNotFound) && !errors.Is(e, store.ErrBusy) && ctx.Err() == nil {
								code := "queue_unavailable"
								if errors.Is(e, store.ErrUnauthenticated) {
									code = "worker_credential_unavailable"
								}
								lane.mu.Lock()
								changed := lane.errors[i.Tenant] != code
								lane.errors[i.Tenant] = code
								lane.mu.Unlock()
								if changed {
									emit(Notice{Tenant: i.Tenant, Queue: l.name, State: code})
								}
							}
							continue
						}
						lane.mu.Lock()
						delete(lane.errors, i.Tenant)
						lane.mu.Unlock()
						claimed = true
						emit(Notice{i.Tenant, job.Queue, job.ID(), job.Generation, "running"})
						state := execute(ctx, db, objects, o, i, job)
						if state == "abandoned" {
							state = release(ctx, db, i, job)
						}
						lane.leave(i.Tenant, false)
						if l.name == store.ProjectionLane {
							checkpoints.nudge(i.Tenant)
						}
						emit(Notice{i.Tenant, job.Queue, job.ID(), job.Generation, state})
						break
					}
					if !claimed {
						timer := time.NewTimer(l.idle)
						select {
						case <-ctx.Done():
							timer.Stop()
						case <-timer.C:
						}
					}
				}
			}()
		}
	}
	all.Wait()
	return nil
}

// release hands an attempt that a stopping worker did not finish back to the
// queue at once. If that cannot be confirmed, the lease is left to expire.
func release(parent context.Context, db *store.Store, i store.WorkerIdentity, j store.Job) string {
	ctx, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer done()
	if outcome, e := db.ReleaseJob(ctx, i, j); e == nil {
		if outcome == "cancelled" {
			return outcome
		}
		return "released"
	}
	return "abandoned"
}
func execute(parent context.Context, db *store.Store, objects *blob.Local, o Options, i store.WorkerIdentity, j store.Job) string {
	if j.Kind == store.NotificationKind {
		return executeNotification(parent, db, o, i, j)
	}
	if j.Kind == "hold.matter.operation" {
		return executeHoldMatter(parent, db, o, i, j)
	}
	if j.Kind == "repository.retention" {
		return executeRetention(parent, db, o, i, j)
	}
	if j.Kind == "storage.repair" {
		return executeRepair(parent, db, objects, o, i, j)
	}
	if j.Kind == "storage.cas_reclaim" {
		return executeCASReclaim(parent, db, objects, o, i, j)
	}
	if j.Kind == "storage.staging_reclaim" {
		return executeStagingReclaim(parent, db, objects, o, i, j)
	}
	if j.Kind == "storage.inventory" {
		return executeInventory(parent, db, objects, o, i, j)
	}
	if j.Queue == "maintenance" {
		ctx, cancel := context.WithTimeout(parent, min(o.Timeout, o.Lease))
		defer cancel()
		outcome, e := db.ReconcileLeases(ctx, i, j)
		if e == nil {
			return outcome
		}
		if parent.Err() != nil {
			return "abandoned"
		}
		if errors.Is(e, store.ErrJobLeaseLost) || errors.Is(e, store.ErrUnauthenticated) {
			return "lease_or_credential_lost"
		}
		complete, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
		defer done()
		outcome, e = db.FailJob(complete, i, j, "handler_failure", errors.Is(e, store.ErrConflict))
		if e != nil {
			return "completion_unconfirmed"
		}
		return outcome
	}
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	stopHeart, heartError := keepJobLease(ctx, db, i, j, o.Lease, cancel)
	defer stopHeart()
	var projection store.EventProjection
	var status string
	var e error
	var sweepItem store.SweepItem
	if j.Queue == "events" {
		projection, e = db.JobEvent(ctx, i, j, o.MaxEventBytes)
	} else if j.Kind == "storage.sweep" {
		var empty bool
		sweepItem, empty, e = db.NextSweepItem(ctx, i, j)
		if e == nil && !empty {
			status, e = objects.CheckStored(ctx, i.Tenant, sweepItem.Digest, sweepItem.Size, o.MaxObjectBytes, o.BytesPerSecond)
		}
	} else {
		var target store.IntegrityTarget
		var current bool
		target, current, e = db.JobIntegrityTarget(ctx, i, j)
		if e == nil {
			if !current {
				status = "superseded"
			} else {
				status, e = objects.CheckStored(ctx, i.Tenant, target.Digest, target.Size, o.MaxObjectBytes, o.BytesPerSecond)
			}
		}
	}
	if parent.Err() != nil {
		return "abandoned"
	}
	heartbeat := heartError()
	if heartbeat != nil && !errors.Is(heartbeat, store.ErrJobCancelled) {
		return "lease_or_credential_lost"
	}
	complete, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer done()
	var outcome string
	switch {
	case errors.Is(heartbeat, store.ErrJobCancelled) || errors.Is(e, store.ErrJobCancelled):
		outcome, e = db.FailJob(complete, i, j, "worker_stopped", false)
	case j.Queue == "events" && e == nil:
		outcome, e = db.FinishEvent(complete, i, j, projection)
	case j.Kind == "storage.sweep" && (e == nil || errors.Is(e, context.DeadlineExceeded)):
		if sweepItem.Ordinal > 0 && status == "" {
			status = "timeout"
		}
		outcome, e = db.FinishSweepItem(complete, i, j, sweepItem, status)
	case j.Queue == "integrity" && (e == nil || errors.Is(e, context.DeadlineExceeded)):
		if status == "" {
			status = "timeout"
		}
		outcome, e = db.FinishIntegrity(complete, i, j, status)
	default:
		code, permanent := "handler_failure", false
		if errors.Is(e, store.ErrMetadataLimit) {
			code, permanent = "event_budget", true
		} else if errors.Is(e, store.ErrConflict) || errors.Is(e, store.ErrScheduleEvidence) {
			code, permanent = "invalid_event", true
			if j.Queue == "integrity" {
				code = "invalid_target"
			}
		} else if errors.Is(e, context.DeadlineExceeded) {
			code = "handler_timeout"
		}
		outcome, e = db.FailJob(complete, i, j, code, permanent)
	}
	if e != nil {
		return "completion_unconfirmed"
	}
	return outcome
}
