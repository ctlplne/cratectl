// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"errors"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

// executeCASReclaim removes each previewed CAS object after the store has fenced
// reference inserts and committed the intent for that exact inode, then
// records the physical result (ADR 0077).
func executeCASReclaim(parent context.Context, db *store.Store, objects *blob.Local, o Options, i store.WorkerIdentity, j store.Job) string {
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	stop, heartbeat := keepJobLease(ctx, db, i, j, o.Lease, cancel)
	defer stop()
	var e error
	for {
		var step store.CASReclaimStep
		// Read the storage journal checkpoints afresh for every entry.
		var root string
		var checkpoints blob.JournalCheckpoints
		if root, e = objects.InventoryRoot(i.Tenant); e == nil {
			checkpoints, e = objects.JournalCheckpoints(i.Tenant, root)
		}
		if e != nil {
			break
		}
		step, e = db.NextCASReclaim(ctx, i, j, root, checkpoints)
		if e != nil || step.Done {
			break
		}
		var result string
		result, e = objects.ReclaimCAS(ctx, i.Tenant, step.Root, step.Entry.CASFile, step.Quarantine)
		if e != nil {
			break
		}
		if e = db.RecordCASReclaim(ctx, i, j, step.Entry, result); e != nil {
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
		outcome, e = db.FinishCASReclaim(complete, i, j)
	} else {
		code, permanent := "reclaim_attempt_unconfirmed", false
		switch {
		case errors.Is(e, store.ErrJobCancelled):
			code = "reclaim_cancelled"
		case errors.Is(e, store.ErrCASReclaimAuthorization):
			code, permanent = "reclaim_requester_authorization", true
		case errors.Is(e, store.ErrCASReclaimBusy):
			code = "reclaim_storage_busy"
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
