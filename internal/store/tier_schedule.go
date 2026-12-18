// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Scheduled tiering (ADR 0191): a tenant's administrator configures how old
// a local copy must be and how many to move per run; a worker that has the
// object store moves them on the interval, as that administrator, with the
// checks manual tiering applies (ADR 0136).

// TierSchedule is a tenant's recurring tiering and its last run.
type TierSchedule struct {
	OlderThanDays   int        `json:"older_than_days"`
	Limit           int        `json:"limit"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	Revision        int64      `json:"revision"`
	RequestedBy     string     `json:"requested_by"`
	ConfiguredAt    time.Time  `json:"configured_at"`
	NextDueAt       *time.Time `json:"next_due_at,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastEvicted     int        `json:"last_evicted"`
	LastKept        int        `json:"last_kept"`
	LastBytes       int64      `json:"last_bytes"`
	LastError       string     `json:"last_error,omitempty"`
	hash            string
}

// TierScheduleRequest replaces a tenant's schedule at its expected revision
// (0 creates one). An enabled schedule is due at once.
type TierScheduleRequest struct {
	OlderThanDays    int   `json:"older_than_days"`
	Limit            int   `json:"limit"`
	IntervalSeconds  int   `json:"interval_seconds"`
	Enabled          bool  `json:"enabled"`
	ExpectedRevision int64 `json:"expected_revision"`
}

// Validate bounds a schedule: 1-36500 days, 1-10000 copies a run and an
// interval of an hour to 30 days.
func (r TierScheduleRequest) Validate() error {
	if r.OlderThanDays < 1 || r.OlderThanDays > 36500 || r.Limit < 1 || r.Limit > 10000 || r.IntervalSeconds < 3600 || r.IntervalSeconds > 2592000 || r.ExpectedRevision < 0 {
		return ErrConflict
	}
	return nil
}

// ErrTierScheduleChanged refuses a change made against another revision.
var ErrTierScheduleChanged = errors.New("the tier schedule changed")

func tierScheduleInTx(ctx context.Context, tx pgx.Tx, lock bool) (TierSchedule, error) {
	var out TierSchedule
	// A disabled schedule is due at infinity, which time.Time cannot hold.
	query := `SELECT older_than_days,batch_limit,interval_seconds,enabled,requester_actor,requester_hash,revision,configured_at,
 NULLIF(next_due_at,'infinity'::timestamptz),last_run_at,last_evicted,last_kept,last_bytes,last_error FROM cratectl.tier_schedules`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query).Scan(&out.OlderThanDays, &out.Limit, &out.IntervalSeconds, &out.Enabled, &out.RequestedBy, &out.hash, &out.Revision,
		&out.ConfiguredAt, &out.NextDueAt, &out.LastRunAt, &out.LastEvicted, &out.LastKept, &out.LastBytes, &out.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

// TierScheduleOf reads the tenant's schedule; administrators only.
func (s *Store) TierScheduleOf(ctx context.Context, i Identity) (TierSchedule, error) {
	var out TierSchedule
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		out, err = tierScheduleInTx(ctx, tx, false)
		return err
	})
	return out, err
}

// SetTierSchedule replaces the tenant's schedule at its expected revision in
// one journaled transaction. The caller's credential becomes the schedule's
// authority.
func (s *Store) SetTierSchedule(ctx context.Context, i Identity, key, fp string, r TierScheduleRequest) (Result, error) {
	if err := r.Validate(); err != nil {
		return Result{}, err
	}
	if i.Role != "admin" || i.CredentialHash == "" {
		return Result{}, ErrDenied
	}
	return s.mutateIntent(ctx, i, key, fp, "storage.tier_schedule.changed", true, func(tx pgx.Tx) (any, int, error) {
		current, err := tierScheduleInTx(ctx, tx, true)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, 0, err
		}
		if current.Revision != r.ExpectedRevision {
			return nil, 0, ErrTierScheduleChanged
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.tier_schedules(tenant,older_than_days,batch_limit,interval_seconds,enabled,requester_actor,requester_hash,revision,next_due_at)
VALUES($1,$2,$3,$4,$5,$6,$7,1,CASE WHEN $5 THEN clock_timestamp() ELSE 'infinity'::timestamptz END)
ON CONFLICT(tenant) DO UPDATE SET older_than_days=excluded.older_than_days,batch_limit=excluded.batch_limit,interval_seconds=excluded.interval_seconds,
enabled=excluded.enabled,requester_actor=excluded.requester_actor,requester_hash=excluded.requester_hash,revision=cratectl.tier_schedules.revision+1,
configured_at=clock_timestamp(),next_due_at=excluded.next_due_at,last_error=''`,
			i.Tenant, r.OlderThanDays, r.Limit, r.IntervalSeconds, r.Enabled, i.Actor, i.CredentialHash); err != nil {
			return nil, 0, err
		}
		row, err := tierScheduleInTx(ctx, tx, false)
		return row, 200, err
	})
}

// DueTierSchedule claims the tenant's due run for a worker: it moves the
// schedule's next run an interval ahead and answers the schedule.
// ErrNotFound means nothing is due. A schedule whose administrator's
// credential no longer authenticates is disabled instead, and reported.
func (s *Store) DueTierSchedule(ctx context.Context, wi WorkerIdentity) (TierSchedule, error) {
	var out TierSchedule
	worker := Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}
	disabled := false
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		row, err := tierScheduleInTx(ctx, tx, true)
		if err != nil {
			return err
		}
		if !row.Enabled || row.NextDueAt == nil || row.NextDueAt.After(time.Now()) {
			return ErrNotFound
		}
		requester := Identity{Tenant: wi.Tenant, Actor: row.RequestedBy, Role: "admin", CredentialHash: row.hash}
		if err = checkIdentity(ctx, tx, requester); errors.Is(err, ErrUnauthenticated) {
			disabled = true
			if _, err := tx.Exec(ctx, `UPDATE cratectl.tier_schedules SET enabled=false,next_due_at='infinity',last_error='schedule_authorization_unavailable'`); err != nil {
				return err
			}
			return appendEventIntent(ctx, tx, worker, "storage.tier_schedule.disabled", map[string]any{"schedule_revision": row.Revision, "reason": "schedule_authorization_unavailable"}, true)
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.tier_schedules SET next_due_at=clock_timestamp()+make_interval(secs=>$1::double precision)`, float64(row.IntervalSeconds)); err != nil {
			return err
		}
		out = row
		return nil
	})
	if err == nil && disabled {
		return out, ErrNotFound
	}
	return out, err
}

// TierScheduleRun is what one scheduled run moved.
type TierScheduleRun struct {
	Evicted int      `json:"evicted"`
	Kept    int      `json:"kept"`
	Bytes   int64    `json:"bytes"`
	Digests []string `json:"digests"`
	Error   string   `json:"error,omitempty"`
}

// RecordTierScheduleRun records a claimed run's outcome against the
// schedule revision that was claimed, and journals it as manual tiering is.
func (s *Store) RecordTierScheduleRun(ctx context.Context, wi WorkerIdentity, schedule TierSchedule, run TierScheduleRun) error {
	worker := Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}
	return s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE cratectl.tier_schedules SET last_run_at=clock_timestamp(),last_evicted=$1,last_kept=$2,last_bytes=$3,last_error=$4 WHERE revision=$5`,
			run.Evicted, run.Kept, run.Bytes, run.Error, schedule.Revision); err != nil {
			return err
		}
		return appendEventIntent(ctx, tx, worker, "storage.tier.evicted", map[string]any{"schedule_revision": schedule.Revision, "older_than_days": schedule.OlderThanDays,
			"evicted": run.Evicted, "kept": run.Kept, "bytes": run.Bytes, "digests": run.Digests, "error": run.Error, "requester": schedule.RequestedBy}, true)
	})
}
