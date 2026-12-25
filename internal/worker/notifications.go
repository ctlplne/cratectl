// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// deliveryTimeout bounds one attempt. A receiver should store the message and
// answer, and work on it afterwards.
const deliveryTimeout = 10 * time.Second

// executeNotification makes one delivery attempt of a notification job
// (ADR 0159) through o.Deliver and records it. A worker without delivery
// configured leaves the job to retry under the queue's policy, so the
// intent stays visible rather than lost.
func executeNotification(parent context.Context, db *store.Store, o Options, i store.WorkerIdentity, j store.Job) string {
	outcome, code := "retry", "notification_worker_disabled"
	if o.Deliver != nil {
		ctx, cancel := context.WithTimeout(parent, min(o.Timeout, o.Lease, deliveryTimeout))
		outcome, code = o.Deliver(ctx, i.Tenant, j.Target)
		cancel()
		if parent.Err() != nil {
			return "abandoned"
		}
	}
	complete, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer done()
	state, e := db.FinishNotification(complete, i, j, outcome, code)
	if e != nil {
		if errors.Is(e, store.ErrJobLeaseLost) || errors.Is(e, store.ErrUnauthenticated) {
			return "lease_or_credential_lost"
		}
		return "completion_unconfirmed"
	}
	return state
}
