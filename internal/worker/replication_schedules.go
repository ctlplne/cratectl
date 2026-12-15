// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// runReplicationSchedules runs due replica passes, one at a time, across the
// worker's tenants (ADR 0109). Each pass runs as the administrator who
// enabled its schedule; a schedule whose authorization lapsed is disabled by
// the store and reported once.
func runReplicationSchedules(ctx context.Context, db *store.Store, o Options, emit func(Notice)) {
	next := 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 30*time.Second))
		repo, requester, err := db.DueReplication(attempt, i)
		cancel()
		state := ""
		switch {
		case err == nil:
			run, cancel := context.WithTimeout(ctx, o.Timeout)
			state, err = o.Replicate(run, requester, repo)
			cancel()
			if err != nil {
				state = "replication_run_unavailable"
			}
			emit(Notice{Tenant: i.Tenant, Queue: "replication", Job: repo, State: "replication_" + state})
			continue
		case errors.Is(err, store.ErrReplicationAuthorization):
			state = "replication_schedule_authorization_unavailable"
		case errors.Is(err, store.ErrUnauthenticated):
			state = "replication_worker_credential_unavailable"
		case !errors.Is(err, store.ErrNotFound) && ctx.Err() == nil:
			state = "replication_schedule_unavailable"
		}
		if state != "" && last[i.Tenant] != state {
			emit(Notice{Tenant: i.Tenant, Queue: "replication", State: state})
		}
		last[i.Tenant] = state
		timer := time.NewTimer(max(o.Poll, time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
