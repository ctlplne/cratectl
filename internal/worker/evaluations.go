// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// runScheduledEvaluations evaluates scans again when time has changed what
// their policy decides (ADR 0164): a maturity period ended, a waiver
// expired or a feed's snapshot went stale. Due work is done back to back
// across the worker's tenants; the loop rests for a poll interval only
// after a round in which no tenant had any due.
func runScheduledEvaluations(ctx context.Context, db *store.Store, o Options, emit func(Notice)) {
	duties := []func(context.Context, store.WorkerIdentity) (string, string, error){
		func(ctx context.Context, i store.WorkerIdentity) (string, string, error) {
			out, err := db.ReleaseNextMatured(ctx, i)
			return out.Repository + "/" + out.Path, "maturity_" + out.Decision, err
		},
		func(ctx context.Context, i store.WorkerIdentity) (string, string, error) {
			out, err := db.ApplyNextWaiverExpiry(ctx, i)
			return out.Repository + "/" + out.Waiver, out.Kind + "_" + strconv.Itoa(out.Evaluated), err
		},
		func(ctx context.Context, i store.WorkerIdentity) (string, string, error) {
			out, err := db.ApplyNextStaleness(ctx, i)
			return out.Feed + "@" + strconv.FormatInt(out.Version, 10), out.Kind + "_" + strconv.Itoa(out.Evaluated), err
		},
	}
	next, idle := 0, 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		worked, failed := false, ""
		for _, duty := range duties {
			attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 30*time.Second))
			job, state, err := duty(attempt, i)
			cancel()
			switch {
			case err == nil:
				worked = true
				emit(Notice{Tenant: i.Tenant, Queue: "maintenance", Job: job, State: state})
			case errors.Is(err, store.ErrNotFound):
			case ctx.Err() == nil:
				failed = "scheduled_evaluation_unavailable"
				if errors.Is(err, store.ErrUnauthenticated) {
					failed = "scheduled_evaluation_worker_credential_unavailable"
				}
			}
			if worked || failed != "" {
				break
			}
		}
		if failed != "" && last[i.Tenant] != failed {
			emit(Notice{Tenant: i.Tenant, Queue: "maintenance", State: failed})
		}
		last[i.Tenant] = failed
		if worked {
			idle = 0
			continue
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
