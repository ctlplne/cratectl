// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

// executeStagingReclaim removes each previewed staging file after the store has
// committed the intent for that exact name, then records the physical result.
func executeStagingReclaim(parent context.Context, db *store.Store, objects *blob.Local, o Options, i store.WorkerIdentity, j store.Job) string {
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	stop, heartbeat := keepJobLease(ctx, db, i, j, o.Lease, cancel)
	defer stop()
	var e error
	for {
		var step store.StagingReclaimStep
		step, e = db.NextStagingReclaim(ctx, i, j)
		if e != nil || step.Done {
			break
		}
		var result string
		result, e = objects.ReclaimStaged(ctx, i.Tenant, step.Root, step.Entry.StagedFile)
		if e != nil {
			break
		}
		if e = db.RecordStagingReclaim(ctx, i, j, step.Entry, result); e != nil {
			break
		}
	}
	if parent.Err() != nil {
		return "abandoned"
	}
	if heart := heartbeat(); heart != nil && !errors.Is(heart, store.ErrJobCancelled) {
		return "lease_or_credential_lost"
	}
	complete, done := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer done()
	var outcome string
	if e == nil {
		outcome, e = db.FinishStagingReclaim(complete, i, j)
	} else {
		code, permanent := "reclaim_attempt_unconfirmed", false
		switch {
		case errors.Is(e, store.ErrJobCancelled):
			code = "reclaim_cancelled"
		case errors.Is(e, store.ErrStagingReclaimAuthorization):
			code, permanent = "reclaim_requester_authorization", true
		case errors.Is(e, store.ErrStagingReclaimLegacy):
			code, permanent = "reclaim_legacy_repairs", true
		case errors.Is(e, blob.ErrStorageChanged):
			code, permanent = "storage_changed", true
		case errors.Is(e, blob.ErrUnsupported):
			code, permanent = "unsupported_storage", true
		case errors.Is(e, store.ErrConflict), errors.Is(e, store.ErrMetadataLimit):
			code, permanent = "invalid_target", true
		}
		outcome, e = db.FailJob(complete, i, j, code, permanent)
	}
	if e != nil {
		return "completion_unconfirmed"
	}
	return outcome
}
