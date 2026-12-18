// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// runPurgeSchedules runs due scheduled purges, one at a time, across the
// worker's tenants (ADR 0165). Each runs as the administrator who enabled
// it; a schedule whose authority lapsed is disabled by the store and
// reported once.
func runPurgeSchedules(ctx context.Context, db *store.Store, o Options, emit func(Notice)) {
	next, idle := 0, 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 30*time.Second))
		run, err := db.RunDuePurgeSchedule(attempt, i)
		cancel()
		switch {
		case err == nil:
			idle = 0
			delete(last, i.Tenant)
			emit(Notice{Tenant: i.Tenant, Queue: "maintenance", Job: run.Repository, Generation: run.Revision, State: "purge_schedule_" + run.State + "_" + strconv.Itoa(run.Purged)})
			continue
		case errors.Is(err, store.ErrNotFound):
			delete(last, i.Tenant)
		case ctx.Err() == nil:
			code := "purge_schedule_unavailable"
			if errors.Is(err, store.ErrUnauthenticated) {
				code = "purge_schedule_worker_credential_unavailable"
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
