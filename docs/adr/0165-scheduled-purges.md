# 0165: Scheduled purges

Status: accepted. Local macOS ARM64 evidence with stock curl, the in-process
worker and real PostgreSQL; no Linux replay yet. Migration 22, not yet
accepted, gains the `purge_schedules` table, with forced RLS like every
tenant table.

## Problem

A purge (ADR 0156) marks long-retired content so that reclamation can
collect its bytes. It needed an administrator to preview and apply it each
time. GOAL section 7 asks for scheduled collection. A schedule must not
widen who can destroy content, must stop when its authority lapses, and
must remain previewable, journaled and restartable.

## Decision

1. **Schedule.** `PUT /api/v1/repositories/NAME/purge-schedule` (an
   administrator, with an Idempotency-Key) accepts these fields.
   - `interval_seconds` (at least 3600)
   - the purge's `retired_seconds` (at least 3600), `max_targets` (1 to
     1000, at least 3 for an enabled Go schedule) and `reason`
   - `enabled`
   - `authorize_future_purges`, which must equal `enabled` because
     irreversible purges require explicit consent
   - `run_immediately`
   - `expected_revision` (0 creates the schedule; a stale revision is
     refused with `409 purge_schedule_changed`).

   `GET` returns it, with `next_due_at` and the last run. Schedules apply
   where purges do: hosted repositories, since ADR 0244 including OCI.
2. **Authority.** The schedule records the administrator who set it and
   that credential's digest. Each run checks that the credential still
   authenticates as that tenant administrator, as replication and
   retention schedules do. If it has expired, been revoked or lost the
   role, the schedule disables itself with `last_error`
   `schedule_authorization_unavailable` and purges nothing. A repository
   that no longer admits purges disables it with
   `schedule_repository_unavailable`. A Go schedule too small to select
   one version stops with `schedule_target_limit_too_small`. Each stop
   is journaled as `repository.purge_schedule.disabled`.
3. **Run.** When due, the worker selects exactly as a preview would (held
   and recently retired content skipped) and marks that selection purged
   in one transaction, as the administrator. The transaction journals
   `repository.purge.applied` with the plan and its digest, and sets the
   next due time. The planner applies holds and age rules before limiting
   its results. A run repeats immediately only when it purged at least
   one path and eligible content remains. All other successful runs
   wait for the next interval. An interrupted run changes nothing and
   runs again when next due.
4. **Reclamation.** It stays a separate, previewed step (ADR 0077). A
   scheduled purge makes bytes collectable exactly as a manual purge does.

## Consequences

- An operator can bound disk growth from retirements without manual
  purges, under an administrator's standing, revocable consent.
- Changing a schedule records the new caller as its authority, so the
  latest administrator to set it owns it.
- Scheduled reclamation, OCI reachability collection and proxy caches
  remain open.
