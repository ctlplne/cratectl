// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// runMaturityReleases evaluates again each scan whose maturity period has
// elapsed, across the worker's tenants (ADR 0164). Due scans are released
// back to back; the loop rests for a poll interval only after a round in
// which no tenant had one due.
func runMaturityReleases(ctx context.Context, db *store.Store, o Options, emit func(Notice)) {
	next, idle := 0, 0
	last := map[string]string{}
	for ctx.Err() == nil {
		i := o.Identities[next]
		next = (next + 1) % len(o.Identities)
		attempt, cancel := context.WithTimeout(ctx, min(o.Timeout, 30*time.Second))
		released, err := db.ReleaseNextMatured(attempt, i)
		cancel()
		switch {
		case err == nil:
			idle = 0
			delete(last, i.Tenant)
			emit(Notice{Tenant: i.Tenant, Queue: "maintenance", Job: released.Repository + "/" + released.Path, State: "maturity_" + released.Decision})
			continue
		case errors.Is(err, store.ErrNotFound):
			delete(last, i.Tenant)
		case ctx.Err() == nil:
			code := "maturity_release_unavailable"
			if errors.Is(err, store.ErrUnauthenticated) {
				code = "maturity_release_worker_credential_unavailable"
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
