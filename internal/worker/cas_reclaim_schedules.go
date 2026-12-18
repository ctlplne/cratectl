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

// runCASReclaimSchedules advances the worker's tenants' scheduled CAS
// reclamations (ADR 0170), one step at a time: each starts an inventory,
// applies a previewed reclamation or records one. A schedule whose
// administrator's authority lapsed is disabled by the store and reported.
func runCASReclaimSchedules(ctx context.Context, db *store.Store, objects *blob.Local, o Options, emit func(Notice)) {
	next, idle := 0, 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 60*time.Second))
		run, err := advanceCASReclaimSchedule(attempt, db, objects, i)
		cancel()
		switch {
		case err == nil:
			idle = 0
			delete(last, i.Tenant)
			emit(Notice{Tenant: i.Tenant, Queue: "maintenance", Job: run.Job, Generation: run.Revision, State: "cas_reclaim_schedule_" + run.State + "_" + strconv.Itoa(run.Reclaimed)})
			continue
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrCASReclaimScheduleWaiting):
			delete(last, i.Tenant)
		case ctx.Err() == nil:
			code := "cas_reclaim_schedule_unavailable"
			if errors.Is(err, store.ErrUnauthenticated) {
				code = "cas_reclaim_schedule_worker_credential_unavailable"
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

func advanceCASReclaimSchedule(ctx context.Context, db *store.Store, objects *blob.Local, i store.WorkerIdentity) (store.CASReclaimScheduleRun, error) {
	return db.AdvanceCASReclaimSchedule(ctx, i, func() (string, blob.JournalCheckpoints, error) {
		root, err := objects.InventoryRoot(i.Tenant)
		if err != nil {
			return "", blob.JournalCheckpoints{}, err
		}
		checkpoints, err := objects.JournalCheckpoints(i.Tenant, root)
		return root, checkpoints, err
	})
}
