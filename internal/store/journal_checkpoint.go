// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"os"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"github.com/jackc/pgx/v5"
)

// JournalContinuity is what storage checkpoints prove about this metadata
// database (ADR 0079). LimitNS is the newest storage time by which the
// database is known to hold every reference it ever held; zero means none is
// proven. Diverged means the journal no longer matches storage, as after a
// restore from an older backup, and the divergence is not yet recorded.
// Restored lists recorded divergences.
type JournalContinuity struct {
	LimitNS  int64                    `json:"limit_ns"`
	Diverged bool                     `json:"diverged"`
	Restored []blob.JournalDivergence `json:"restored"`
}

// Excludes reports why an object modified at modifiedNS may be named by a
// reference this database does not hold, or "" when none can be. A reference
// committed at a time T names bytes stored no earlier than one transfer
// window before T (ADR 0077), so the window widens every interval.
func (c JournalContinuity) Excludes(modifiedNS int64) string {
	window := int64(CASReclaimMinimumAge)
	for _, d := range c.Restored {
		if modifiedNS >= d.RestorePointNS-window && modifiedNS <= d.DetectedNS {
			return "metadata_restored"
		}
	}
	if modifiedNS < c.LimitNS-window {
		return ""
	}
	if c.Diverged {
		return "metadata_restored"
	}
	return "after_journal_checkpoint"
}

func journalHashAt(ctx context.Context, tx pgx.Tx, sequence int64) (string, bool, error) {
	var hash string
	e := tx.QueryRow(ctx, `SELECT hash FROM cratectl.events WHERE sequence=$1`, sequence).Scan(&hash)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", false, nil
	}
	return hash, e == nil, e
}

// journalContinuity compares storage checkpoints, oldest first, with this
// tenant's hash-chained journal. Because every event's hash chains its
// predecessor, a matching checkpoint proves the whole journal before it.
func journalContinuity(ctx context.Context, tx pgx.Tx, c blob.JournalCheckpoints) (JournalContinuity, error) {
	out := JournalContinuity{Restored: append([]blob.JournalDivergence{}, c.Divergences...)}
	if !c.Valid() {
		return out, ErrConflict
	}
	for _, cp := range c.Checkpoints {
		hash, found, e := journalHashAt(ctx, tx, cp.Sequence)
		if e != nil {
			return out, e
		}
		if !found || hash != cp.Hash {
			out.Diverged = true
			break
		}
		out.LimitNS = cp.RecordedNS
	}
	return out, nil
}

// JournalCheckpointStorage reads and durably replaces a tenant's storage-side
// checkpoint record.
type JournalCheckpointStorage interface {
	JournalCheckpoints(tenant, rootID string) (blob.JournalCheckpoints, error)
	WriteJournalCheckpoints(tenant, rootID string, c blob.JournalCheckpoints) error
}

// RecordJournalCheckpoint records, in tenant storage, that this database's
// journal held its newest event by now. The time is taken before the
// transaction, so every reference committed before it is in the journal the
// transaction reads. When stored checkpoints no longer match, it records a
// permanent divergence instead and restarts the checkpoints. The tenant
// journal lock that workerTx holds serializes writers. A tenant with no
// storage root has nothing to protect and is skipped. The state is
// "recorded", "unchanged", "diverged" or "no_storage".
func (s *Store) RecordJournalCheckpoint(ctx context.Context, i WorkerIdentity, files JournalCheckpointStorage, rootID string) (state string, err error) {
	now := time.Now().UnixNano()
	state = "unchanged"
	err = s.workerTx(ctx, i, func(tx pgx.Tx) error {
		var cp blob.JournalCheckpoint
		e := tx.QueryRow(ctx, `SELECT sequence,hash FROM cratectl.events ORDER BY sequence DESC LIMIT 1`).Scan(&cp.Sequence, &cp.Hash)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		cp.RecordedNS = now
		c, e := files.JournalCheckpoints(i.Tenant, rootID)
		if e != nil {
			return e
		}
		continuity, e := journalContinuity(ctx, tx, c)
		if e != nil {
			return e
		}
		n := len(c.Checkpoints)
		switch {
		case continuity.Diverged:
			c.Diverge(blob.JournalDivergence{RestorePointNS: continuity.LimitNS, DetectedNS: now, Sequence: cp.Sequence}, cp)
			state = "diverged"
		case n > 0 && c.Checkpoints[n-1].RecordedNS >= now, len(c.Divergences) > 0 && c.Divergences[len(c.Divergences)-1].DetectedNS >= now:
			return nil
		case n > 0 && c.Checkpoints[n-1].Sequence == cp.Sequence:
			// The same newest event, still newest now, extends the proof.
			c.Checkpoints[n-1].RecordedNS = now
			state = "recorded"
		default:
			c.Append(cp)
			state = "recorded"
		}
		if e = files.WriteJournalCheckpoints(i.Tenant, rootID, c); errors.Is(e, os.ErrNotExist) {
			state = "no_storage"
			return nil
		}
		return e
	})
	if err != nil {
		state = ""
	}
	return state, err
}
