// SPDX-License-Identifier: BUSL-1.1
package store

// Scheduled purges (ADR 0165). An administrator can let the worker purge a
// repository's long-retired content on an interval, with the same selection,
// holds and tombstones as a previewed purge (ADR 0156). Each run acts as that
// administrator, and only while the administrator's credential still
// authenticates as one; otherwise the schedule disables itself.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// ErrPurgeScheduleChanged reports a schedule change whose expected revision
// is not the stored one.
var ErrPurgeScheduleChanged = errors.New("purge schedule changed")

// MinPurgeScheduleSeconds is the shortest interval between scheduled purges.
const MinPurgeScheduleSeconds = 3600

// PurgeScheduleSettings is what a scheduled purge selects and how often.
type PurgeScheduleSettings struct {
	IntervalSeconds int64  `json:"interval_seconds"`
	RetiredSeconds  int64  `json:"retired_seconds"`
	MaxTargets      int    `json:"max_targets"`
	Reason          string `json:"reason"`
	Enabled         bool   `json:"enabled"`
}

func (s PurgeScheduleSettings) validate() error {
	if s.IntervalSeconds < MinPurgeScheduleSeconds || s.IntervalSeconds > 31536000 ||
		(PurgeRequest{RetiredSeconds: s.RetiredSeconds, MaxTargets: s.MaxTargets, Reason: s.Reason, DryRun: true}).validate() != nil {
		return ErrPurgeInput
	}
	return nil
}

// PurgeScheduleRequest replaces a repository's schedule. An enabled schedule
// needs the administrator's explicit consent to future purges, which run
// with that administrator's authority. RunImmediately makes it due now.
type PurgeScheduleRequest struct {
	PurgeScheduleSettings
	ExpectedRevision      int64 `json:"expected_revision"`
	AuthorizeFuturePurges bool  `json:"authorize_future_purges"`
	RunImmediately        bool  `json:"run_immediately"`
}

func (r PurgeScheduleRequest) validate() error {
	if r.PurgeScheduleSettings.validate() != nil || r.ExpectedRevision < 0 || r.ExpectedRevision == math.MaxInt64 ||
		r.Enabled != r.AuthorizeFuturePurges || r.RunImmediately && !r.Enabled || !utf8.ValidString(r.Reason) || strings.TrimSpace(r.Reason) != r.Reason {
		return ErrPurgeInput
	}
	return nil
}

// PurgeSchedule is a repository's schedule and its last run.
type PurgeSchedule struct {
	PurgeScheduleSettings
	Repository      string     `json:"repository"`
	Revision        int64      `json:"revision"`
	AuthorizedActor string     `json:"authorized_actor"`
	ConfiguredAt    time.Time  `json:"configured_at"`
	NextDueAt       *time.Time `json:"next_due_at,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastPurged      int        `json:"last_purged"`
	LastError       string     `json:"last_error,omitempty"`
}

func purgeScheduleInTx(ctx context.Context, tx pgx.Tx, repo string, lock bool) (PurgeSchedule, string, error) {
	out := PurgeSchedule{Repository: repo}
	var raw []byte
	var hash string
	var next *time.Time
	// A disabled schedule is due at infinity, which time.Time cannot hold.
	query := `SELECT configuration,enabled,requester_actor,requester_hash,revision,configured_at,NULLIF(next_due_at,'infinity'::timestamptz),last_run_at,last_purged,last_error FROM cratectl.purge_schedules WHERE repository=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query, repo).Scan(&raw, &out.Enabled, &out.AuthorizedActor, &hash, &out.Revision, &out.ConfiguredAt, &next, &out.LastRunAt, &out.LastPurged, &out.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, "", ErrNotFound
	}
	if err != nil {
		return out, "", err
	}
	enabled := out.Enabled
	if len(raw) > 4096 || json.Unmarshal(raw, &out.PurgeScheduleSettings) != nil || out.PurgeScheduleSettings.validate() != nil {
		return out, "", errors.New("invalid durable purge schedule")
	}
	out.Enabled = enabled
	if out.Enabled {
		out.NextDueAt = next
	}
	return out, hash, nil
}

// An enabled schedule must be able to select at least one whole version.
// Always allow an administrator to read or disable an older schedule.
func (s PurgeScheduleSettings) fits(record Repository) bool {
	return !s.Enabled || record.Format != "go" || s.MaxTargets >= 3
}

// PurgeScheduleOf reads a repository's schedule; administrators only.
func (s *Store) PurgeScheduleOf(ctx context.Context, i Identity, repo string) (PurgeSchedule, error) {
	var out PurgeSchedule
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := purgeRepository(ctx, tx, i, repo); err != nil {
			return err
		}
		var err error
		out, _, err = purgeScheduleInTx(ctx, tx, repo, false)
		return err
	})
	return out, err
}

// SetPurgeSchedule replaces a repository's schedule at its expected revision
// (0 creates one) in one journaled transaction. The caller's credential
// becomes the schedule's authority.
func (s *Store) SetPurgeSchedule(ctx context.Context, i Identity, repo, key, fp string, r PurgeScheduleRequest) (Result, error) {
	if err := r.validate(); err != nil {
		return Result{}, err
	}
	if i.Role != "admin" || i.CredentialHash == "" {
		return Result{}, ErrDenied
	}
	return s.MutateRepository(ctx, i, repo, key, fp, "repository.purge_schedule.changed", func(tx pgx.Tx) (any, int, error) {
		record, err := purgeRepository(ctx, tx, i, repo)
		if err != nil {
			return nil, 0, err
		}
		if !r.fits(record) {
			return nil, 0, ErrPurgeInput
		}
		current, _, err := purgeScheduleInTx(ctx, tx, repo, true)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, 0, err
		}
		if current.Revision != r.ExpectedRevision {
			return nil, 0, ErrPurgeScheduleChanged
		}
		raw, err := json.Marshal(r.PurgeScheduleSettings)
		if err != nil {
			return nil, 0, err
		}
		due := "never"
		if r.RunImmediately {
			due = "now"
		} else if r.Enabled {
			due = "interval"
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.purge_schedules(tenant,repository,configuration,enabled,requester_actor,requester_hash,revision,next_due_at)
VALUES($1,$2,$3,$4,$5,$6,1,CASE $8::text WHEN 'now' THEN clock_timestamp() WHEN 'interval' THEN clock_timestamp()+make_interval(secs=>$7::double precision) ELSE 'infinity'::timestamptz END)
ON CONFLICT(tenant,repository) DO UPDATE SET configuration=excluded.configuration,enabled=excluded.enabled,
requester_actor=excluded.requester_actor,requester_hash=excluded.requester_hash,revision=cratectl.purge_schedules.revision+1,configured_at=clock_timestamp(),
next_due_at=excluded.next_due_at,last_error=''`, i.Tenant, repo, raw, r.Enabled, i.Actor, i.CredentialHash, float64(r.IntervalSeconds), due); err != nil {
			return nil, 0, err
		}
		out, _, err := purgeScheduleInTx(ctx, tx, repo, false)
		return out, 200, err
	})
}

// PurgeScheduleRun reports one scheduled purge the worker ran or stopped.
type PurgeScheduleRun struct {
	Repository string `json:"repository"`
	Revision   int64  `json:"schedule_revision"`
	State      string `json:"state"`
	Purged     int    `json:"purged"`
	More       bool   `json:"more"`
	Digest     string `json:"digest,omitempty"`
}

// RunDuePurgeSchedule runs the next due scheduled purge as the administrator
// who enabled it: it selects as a preview would and marks that selection
// purged in one journaled transaction. Only a run that purged at least one
// path and has more to scan is due again at once. A schedule whose administrator no
// longer authenticates as one, or whose repository no longer admits purges,
// is disabled with the reason recorded. ErrNotFound means none is due.
func (s *Store) RunDuePurgeSchedule(ctx context.Context, wi WorkerIdentity) (PurgeScheduleRun, error) {
	var out PurgeScheduleRun
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT repository FROM cratectl.purge_schedules WHERE enabled AND next_due_at<=clock_timestamp()
ORDER BY next_due_at,repository LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&out.Repository)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		schedule, hash, err := purgeScheduleInTx(ctx, tx, out.Repository, true)
		if err != nil {
			return err
		}
		out.Revision = schedule.Revision
		requester := Identity{Tenant: wi.Tenant, Actor: schedule.AuthorizedActor, Role: "admin", CredentialHash: hash}
		stop := func(code string) error {
			out.State = code
			if _, err := tx.Exec(ctx, `UPDATE cratectl.purge_schedules SET enabled=false,next_due_at='infinity',last_error=$2 WHERE repository=$1`, out.Repository, code); err != nil {
				return err
			}
			return appendEventIntent(ctx, tx, Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}, "repository.purge_schedule.disabled", out, true)
		}
		if err = checkIdentity(ctx, tx, requester); errors.Is(err, ErrUnauthenticated) {
			return stop("schedule_authorization_unavailable")
		} else if err != nil {
			return err
		}
		record, err := purgeRepository(ctx, tx, requester, out.Repository)
		if errors.Is(err, ErrDenied) || errors.Is(err, ErrPurgeInput) || errors.Is(err, ErrNotFound) {
			return stop("schedule_repository_unavailable")
		}
		if err != nil {
			return err
		}
		if !schedule.fits(record) {
			return stop("schedule_target_limit_too_small")
		}
		plan, err := selectPurge(ctx, tx, record, PurgeRequest{RetiredSeconds: schedule.RetiredSeconds, MaxTargets: schedule.MaxTargets, Reason: schedule.Reason, DryRun: true})
		if err != nil {
			return err
		}
		sequence, err := nextEventSequence(ctx, tx, requester)
		if err != nil {
			return err
		}
		for _, item := range plan.Items {
			tag, err := tx.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET purged_at=clock_timestamp(),revision=revision+1,reason=$5,actor=$6,changed_at=clock_timestamp(),change_sequence=$7
 WHERE repository=$1 AND path=$2 AND digest=$3 AND revision=$4 AND deleted AND purged_at IS NULL`, out.Repository, item.Path, item.Digest, item.Revision, schedule.Reason, requester.Actor, sequence)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrPurgeChanged
			}
		}
		plan.Purged = len(plan.Items)
		out.State, out.Purged, out.More, out.Digest = "applied", plan.Purged, plan.More, plan.Digest
		// Requeue only after making progress. An empty selection must
		// never be immediately retried, even if a planner reports more.
		if _, err = tx.Exec(ctx, `UPDATE cratectl.purge_schedules SET last_run_at=clock_timestamp(),last_purged=$2,last_error='',
next_due_at=CASE WHEN $4::boolean THEN clock_timestamp() ELSE clock_timestamp()+make_interval(secs=>$3::double precision) END WHERE repository=$1`,
			out.Repository, plan.Purged, float64(schedule.IntervalSeconds), plan.More && plan.Purged > 0); err != nil {
			return err
		}
		return appendEventIntent(ctx, tx, requester, "repository.purge.applied", map[string]any{"plan": plan, "schedule_revision": schedule.Revision, "worker": wi.Actor}, true)
	})
	return out, err
}
