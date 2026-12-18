// SPDX-License-Identifier: BUSL-1.1
package store

// Scheduled CAS reclamation (ADR 0170). An administrator can let the worker
// reclaim the tenant's unreferenced stored objects on an interval, through
// the same inventory, preview and admitted job a manual reclamation uses
// (ADR 0077). Each run acts as that administrator, and only while the
// administrator's credential still authenticates as one; otherwise the
// schedule disables itself. A run spans several worker passes: it starts an
// inventory, then previews and applies a reclamation once the inventory has
// succeeded, then records what the reclamation job removed. Every start is
// keyed by the schedule's revision and run number, so a pass a crash
// interrupted replays the same start instead of making another.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// ErrCASReclaimScheduleChanged reports a schedule change whose expected
// revision is not the stored one.
var ErrCASReclaimScheduleChanged = errors.New("CAS reclamation schedule changed")

// MinCASReclaimScheduleSeconds is the shortest interval between runs.
const MinCASReclaimScheduleSeconds = 3600

// CASReclaimScheduleSettings is how often a scheduled reclamation runs, the
// inventory page size it uses and the reason it records.
type CASReclaimScheduleSettings struct {
	IntervalSeconds int64  `json:"interval_seconds"`
	PageSize        int    `json:"page_size"`
	Reason          string `json:"reason"`
	Enabled         bool   `json:"enabled"`
}

func (s CASReclaimScheduleSettings) validate() error {
	if s.IntervalSeconds < MinCASReclaimScheduleSeconds || s.IntervalSeconds > 31536000 || s.PageSize < 1 || s.PageSize > 1000 ||
		!validLifecycleReason(s.Reason) || strings.TrimSpace(s.Reason) == "" || strings.TrimSpace(s.Reason) != s.Reason || !utf8.ValidString(s.Reason) {
		return ErrCASReclaimInput
	}
	return nil
}

// CASReclaimScheduleRequest replaces the tenant's schedule. Enabling needs
// the administrator's explicit consent to future reclamation, which runs
// with that administrator's authority. RunImmediately makes it due now.
type CASReclaimScheduleRequest struct {
	CASReclaimScheduleSettings
	ExpectedRevision           int64 `json:"expected_revision"`
	AuthorizeFutureReclamation bool  `json:"authorize_future_reclamation"`
	RunImmediately             bool  `json:"run_immediately"`
}

func (r CASReclaimScheduleRequest) validate() error {
	if r.CASReclaimScheduleSettings.validate() != nil || r.ExpectedRevision < 0 || r.ExpectedRevision == math.MaxInt64 ||
		r.Enabled != r.AuthorizeFutureReclamation || r.RunImmediately && !r.Enabled {
		return ErrCASReclaimInput
	}
	return nil
}

// casReclaimLimits are the server's inventory limits when the schedule was
// set; scheduled inventories use them.
type casReclaimLimits struct {
	Inventory InventoryLimits `json:"inventory"`
	Budget    int             `json:"sweep_target_budget"`
}

// CASReclaimSchedule is the tenant's schedule and the state of its run.
type CASReclaimSchedule struct {
	CASReclaimScheduleSettings
	Revision        int64      `json:"revision"`
	AuthorizedActor string     `json:"authorized_actor"`
	ConfiguredAt    time.Time  `json:"configured_at"`
	NextDueAt       *time.Time `json:"next_due_at,omitempty"`
	// Phase is idle between runs, inventory while the run's inventory is
	// pending or running, and reclaim while its reclamation job is.
	Phase         string     `json:"phase"`
	Run           int64      `json:"run"`
	InventoryJob  string     `json:"inventory_job,omitempty"`
	ReclaimJob    string     `json:"reclaim_job,omitempty"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastReclaimed int        `json:"last_reclaimed"`
	LastError     string     `json:"last_error,omitempty"`
}

type casReclaimScheduleRow struct {
	CASReclaimSchedule
	hash          string
	limits        casReclaimLimits
	previewDigest string
}

func casReclaimScheduleInTx(ctx context.Context, tx pgx.Tx, lock bool) (casReclaimScheduleRow, error) {
	var out casReclaimScheduleRow
	var raw, limits []byte
	var next *time.Time
	// A disabled schedule is due at infinity, which time.Time cannot hold.
	query := `SELECT configuration,limits,enabled,requester_actor,requester_hash,revision,configured_at,NULLIF(next_due_at,'infinity'::timestamptz),
 phase,run,inventory_job,preview_digest,reclaim_job,last_run_at,last_reclaimed,last_error FROM cratectl.cas_reclaim_schedules`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query).Scan(&raw, &limits, &out.Enabled, &out.AuthorizedActor, &out.hash, &out.Revision, &out.ConfiguredAt, &next,
		&out.Phase, &out.Run, &out.InventoryJob, &out.previewDigest, &out.ReclaimJob, &out.LastRunAt, &out.LastReclaimed, &out.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	enabled := out.Enabled
	if json.Unmarshal(raw, &out.CASReclaimScheduleSettings) != nil || out.CASReclaimScheduleSettings.validate() != nil || json.Unmarshal(limits, &out.limits) != nil {
		return out, errors.New("invalid durable CAS reclamation schedule")
	}
	out.Enabled = enabled
	if out.Enabled {
		out.NextDueAt = next
	}
	return out, nil
}

// CASReclaimScheduleOf reads the tenant's schedule; administrators only.
func (s *Store) CASReclaimScheduleOf(ctx context.Context, i Identity) (CASReclaimSchedule, error) {
	var out CASReclaimSchedule
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		row, err := casReclaimScheduleInTx(ctx, tx, false)
		out = row.CASReclaimSchedule
		return err
	})
	return out, err
}

// SetCASReclaimSchedule replaces the tenant's schedule at its expected
// revision (0 creates one) in one journaled transaction. The caller's
// credential becomes the schedule's authority, and the server's inventory
// limits become those of its inventories. A replaced schedule starts a new
// run when next due.
func (s *Store) SetCASReclaimSchedule(ctx context.Context, i Identity, key, fp string, r CASReclaimScheduleRequest, limits InventoryLimits, budget int) (Result, error) {
	if err := r.validate(); err != nil {
		return Result{}, err
	}
	if i.Role != "admin" || i.CredentialHash == "" {
		return Result{}, ErrDenied
	}
	if limits.Validate(r.PageSize) != nil || budget < 1 {
		return Result{}, ErrCASReclaimInput
	}
	return s.mutateIntent(ctx, i, key, fp, "storage.cas_reclaim_schedule.changed", true, func(tx pgx.Tx) (any, int, error) {
		current, err := casReclaimScheduleInTx(ctx, tx, true)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, 0, err
		}
		if current.Revision != r.ExpectedRevision {
			return nil, 0, ErrCASReclaimScheduleChanged
		}
		raw, err := json.Marshal(r.CASReclaimScheduleSettings)
		if err != nil {
			return nil, 0, err
		}
		captured, err := json.Marshal(casReclaimLimits{Inventory: limits, Budget: budget})
		if err != nil {
			return nil, 0, err
		}
		due := "never"
		if r.RunImmediately {
			due = "now"
		} else if r.Enabled {
			due = "interval"
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.cas_reclaim_schedules(tenant,configuration,limits,enabled,requester_actor,requester_hash,revision,next_due_at)
VALUES($1,$2,$3,$4,$5,$6,1,CASE $8::text WHEN 'now' THEN clock_timestamp() WHEN 'interval' THEN clock_timestamp()+make_interval(secs=>$7::double precision) ELSE 'infinity'::timestamptz END)
ON CONFLICT(tenant) DO UPDATE SET configuration=excluded.configuration,limits=excluded.limits,enabled=excluded.enabled,
requester_actor=excluded.requester_actor,requester_hash=excluded.requester_hash,revision=cratectl.cas_reclaim_schedules.revision+1,configured_at=clock_timestamp(),
next_due_at=excluded.next_due_at,phase='idle',inventory_job='',preview_digest='',reclaim_job='',last_error=''`,
			i.Tenant, raw, captured, r.Enabled, i.Actor, i.CredentialHash, float64(r.IntervalSeconds), due); err != nil {
			return nil, 0, err
		}
		row, err := casReclaimScheduleInTx(ctx, tx, false)
		return row.CASReclaimSchedule, 200, err
	})
}

// CASReclaimScheduleRun reports one step the worker took.
type CASReclaimScheduleRun struct {
	Revision  int64  `json:"schedule_revision"`
	Run       int64  `json:"run"`
	State     string `json:"state"`
	Job       string `json:"job,omitempty"`
	Reclaimed int    `json:"reclaimed"`
}

// ErrCASReclaimScheduleWaiting reports a run whose job is still working.
var ErrCASReclaimScheduleWaiting = errors.New("the scheduled reclamation's job is still working")

// AdvanceCASReclaimSchedule takes the next step of the tenant's schedule:
// it starts a due run's inventory, previews and applies a reclamation of a
// succeeded inventory, or records a finished reclamation. root and
// checkpoints, which storage reads only when a step needs them, describe
// the worker's storage as a manual reclamation's do. ErrNotFound means
// nothing is due; ErrCASReclaimScheduleWaiting that the run's job is still
// working.
func (s *Store) AdvanceCASReclaimSchedule(ctx context.Context, wi WorkerIdentity, storage func() (string, blob.JournalCheckpoints, error)) (CASReclaimScheduleRun, error) {
	var out CASReclaimScheduleRun
	var row casReclaimScheduleRow
	var requester Identity
	worker := Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}
	// finish ends the run: the schedule is idle and due again after its
	// interval, or at once when the reclamation left more.
	finish := func(tx pgx.Tx, state, code string, reclaimed int, again bool) error {
		out.State, out.Reclaimed = state, reclaimed
		if _, err := tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET phase='idle',inventory_job='',preview_digest='',reclaim_job='',last_run_at=clock_timestamp(),
last_reclaimed=$1,last_error=$2,next_due_at=CASE WHEN $4::boolean THEN clock_timestamp() ELSE clock_timestamp()+make_interval(secs=>$3::double precision) END`,
			reclaimed, code, float64(row.IntervalSeconds), again); err != nil {
			return err
		}
		return appendEventIntent(ctx, tx, worker, "storage.cas_reclaim_schedule.finished", map[string]any{"schedule_revision": row.Revision, "run": row.Run,
			"state": state, "error": code, "reclaimed": reclaimed, "inventory": row.InventoryJob, "reclamation": row.ReclaimJob, "requester": row.AuthorizedActor}, true)
	}
	// First pass: lock the schedule, check its authority and decide.
	err := s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		var err error
		if row, err = casReclaimScheduleInTx(ctx, tx, true); err != nil {
			return err
		}
		if !row.Enabled || row.Phase == "idle" && (row.NextDueAt == nil || row.NextDueAt.After(time.Now())) {
			return ErrNotFound
		}
		out.Revision = row.Revision
		requester = Identity{Tenant: wi.Tenant, Actor: row.AuthorizedActor, Role: "admin", CredentialHash: row.hash}
		if err = checkIdentity(ctx, tx, requester); errors.Is(err, ErrUnauthenticated) {
			out.State = "schedule_authorization_unavailable"
			if _, err := tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET enabled=false,next_due_at='infinity',phase='idle',inventory_job='',preview_digest='',reclaim_job='',last_error=$1`, out.State); err != nil {
				return err
			}
			return appendEventIntent(ctx, tx, worker, "storage.cas_reclaim_schedule.disabled", map[string]any{"schedule_revision": row.Revision, "reason": out.State}, true)
		} else if err != nil {
			return err
		}
		if row.Phase == "idle" {
			row.Run++
			row.Phase = "inventory"
			if _, err := tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET phase='inventory',run=$1,inventory_job='',preview_digest='',reclaim_job=''`, row.Run); err != nil {
				return err
			}
		}
		out.Run = row.Run
		job := row.InventoryJob
		if row.Phase == "reclaim" {
			job = row.ReclaimJob
		}
		if job == "" {
			return nil
		}
		sequence, task, err := ParseJobID(job)
		if err != nil {
			return err
		}
		var state string
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT state,payload FROM cratectl.jobs WHERE sequence=$1 AND task=$2`, sequence, task).Scan(&state, &payload); err != nil {
			return err
		}
		switch {
		case state == "succeeded" && row.Phase == "reclaim":
			var p casReclaimPublic
			if json.Unmarshal(payload, &p) != nil {
				return errors.New("invalid durable CAS reclamation job")
			}
			removed := 0
			for _, o := range p.Outcomes {
				if o.Result == "removed" {
					removed++
				}
			}
			return finish(tx, "reclaimed", "", removed, p.More)
		case state == "succeeded":
			return nil
		case state == "failed" || state == "cancelled" || state == "uncertain":
			return finish(tx, "failed", row.Phase+"_"+state, 0, false)
		default:
			return ErrCASReclaimScheduleWaiting
		}
	})
	if err != nil || out.State != "" {
		return out, err
	}
	root, checkpoints, err := storage()
	if err != nil {
		return out, err
	}
	prefix := "cas-reclaim-schedule-" + strconv.FormatInt(row.Revision, 10) + "-" + strconv.FormatInt(row.Run, 10)
	record := func(column, value string) error {
		return s.workerTx(ctx, wi, func(tx pgx.Tx) error {
			current, err := casReclaimScheduleInTx(ctx, tx, true)
			if err != nil {
				return err
			}
			if current.Revision != row.Revision || current.Run != row.Run {
				return ErrCASReclaimScheduleChanged
			}
			_, err = tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET `+column+`=$1`, value)
			return err
		})
	}
	switch {
	case row.Phase == "inventory" && row.InventoryJob == "":
		// Start the run's inventory, or replay its start.
		input := InventoryRequest{PageSize: row.PageSize}
		raw, _ := json.Marshal(input)
		result, err := s.StartInventory(ctx, requester, prefix+"-inventory", crypt.Digest(append([]byte("cas-reclaim-schedule inventory\n"), raw...)), root, input, row.limits.Inventory, row.limits.Budget)
		if err != nil {
			return out, err
		}
		var started struct {
			Job string `json:"job"`
		}
		if json.Unmarshal(result.Body, &started) != nil || started.Job == "" {
			return out, errors.New("the inventory start returned no job")
		}
		out.State, out.Job = "inventory_started", started.Job
		return out, record("inventory_job", started.Job)
	case row.Phase == "inventory":
		// The inventory succeeded: preview, then apply what the preview
		// names, recording its digest first so a retry replays the apply.
		digest := row.previewDigest
		if digest == "" {
			result, err := s.StartCASReclaim(ctx, requester, "", "", root, checkpoints, CASReclaimRequest{Inventory: row.InventoryJob, Reason: row.Reason, DryRun: true})
			if errors.Is(err, ErrCASReclaimBusy) {
				return out, ErrCASReclaimScheduleWaiting
			}
			if err != nil {
				return out, s.endCASReclaimRun(ctx, wi, row, &out, "preview_failed")
			}
			var plan CASReclaimPlan
			if json.Unmarshal(result.Body, &plan) != nil {
				return out, errors.New("invalid CAS reclamation preview")
			}
			if len(plan.Entries) == 0 {
				return out, s.endCASReclaimRun(ctx, wi, row, &out, "")
			}
			digest = plan.Digest
			if err := record("preview_digest", digest); err != nil {
				return out, err
			}
		}
		request := CASReclaimRequest{Inventory: row.InventoryJob, Reason: row.Reason, PreviewDigest: digest}
		raw, _ := json.Marshal(request)
		result, err := s.StartCASReclaim(ctx, requester, prefix+"-apply", crypt.Digest(append([]byte("cas-reclaim-schedule apply\n"), raw...)), root, checkpoints, request)
		if errors.Is(err, ErrCASReclaimChanged) || errors.Is(err, ErrCASReclaimEmpty) || errors.Is(err, ErrCASReclaimInventory) {
			return out, s.endCASReclaimRun(ctx, wi, row, &out, "preview_changed")
		}
		if err != nil {
			return out, err
		}
		var started struct {
			Job string `json:"job"`
		}
		if json.Unmarshal(result.Body, &started) != nil || started.Job == "" {
			return out, errors.New("the reclamation start returned no job")
		}
		out.State, out.Job = "reclamation_started", started.Job
		return out, s.workerTx(ctx, wi, func(tx pgx.Tx) error {
			current, err := casReclaimScheduleInTx(ctx, tx, true)
			if err != nil {
				return err
			}
			if current.Revision != row.Revision || current.Run != row.Run {
				return ErrCASReclaimScheduleChanged
			}
			_, err = tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET phase='reclaim',reclaim_job=$1`, started.Job)
			return err
		})
	}
	return out, ErrCASReclaimScheduleWaiting
}

// endCASReclaimRun ends a run that reclaimed nothing: its preview found
// nothing to remove, or could not be made or applied.
func (s *Store) endCASReclaimRun(ctx context.Context, wi WorkerIdentity, row casReclaimScheduleRow, out *CASReclaimScheduleRun, code string) error {
	out.State = "nothing_to_reclaim"
	if code != "" {
		out.State = "failed"
	}
	return s.workerTx(ctx, wi, func(tx pgx.Tx) error {
		current, err := casReclaimScheduleInTx(ctx, tx, true)
		if err != nil {
			return err
		}
		if current.Revision != row.Revision || current.Run != row.Run {
			return ErrCASReclaimScheduleChanged
		}
		if _, err := tx.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET phase='idle',inventory_job='',preview_digest='',reclaim_job='',last_run_at=clock_timestamp(),
last_reclaimed=0,last_error=$1,next_due_at=clock_timestamp()+make_interval(secs=>$2::double precision)`, code, float64(row.IntervalSeconds)); err != nil {
			return err
		}
		return appendEventIntent(ctx, tx, Identity{Tenant: wi.Tenant, Actor: wi.Actor, Role: "worker"}, "storage.cas_reclaim_schedule.finished",
			map[string]any{"schedule_revision": row.Revision, "run": row.Run, "state": out.State, "error": code, "reclaimed": 0, "inventory": row.InventoryJob, "requester": row.AuthorizedActor}, true)
	})
}
