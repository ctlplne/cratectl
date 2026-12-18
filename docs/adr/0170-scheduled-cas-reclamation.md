# 0170: Scheduled CAS reclamation

Status: accepted. Local macOS ARM64 evidence with stock curl, the in-process
worker and real PostgreSQL; no Linux replay yet. Migration 22, not yet
accepted, gains the `cas_reclaim_schedules` table, with forced RLS like
every tenant table.

## Problem

Reclaiming unreferenced stored objects (ADR 0077) needed an administrator
to run an inventory, preview a reclamation and apply it each time. GOAL
section 7 asks for scheduled garbage collection. A schedule must not widen
who can remove bytes, must stop when its authority lapses, and must
survive worker restarts between its steps without repeating them.

## Decision

1. **One schedule per tenant.** An administrator sets it with
   `PUT /api/v1/maintenance/cas-reclamation-schedule` and an
   Idempotency-Key. The request carries:
   - `interval_seconds` (at least 3600) and the inventory `page_size`;
   - a `reason`;
   - `enabled`, with `authorize_future_reclamation` equal to it;
   - `run_immediately`;
   - `expected_revision`.

   The server's inventory limits are recorded with the schedule.
2. **Authority.** Every step first checks that the recorded administrator
   credential still authenticates as a tenant administrator. If it does
   not, the schedule disables itself with
   `schedule_authorization_unavailable`, journaled as
   `storage.cas_reclaim_schedule.disabled`.
3. **Phased runs.** A run moves through three phases, each one step per
   worker pass:
   - `idle`, due: start an inventory;
   - `inventory`: once the inventory succeeds, preview, then apply what
     the preview selects;
   - `reclaim`: once the reclamation job succeeds, record the number of
     objects it removed.

   Each start goes through the same store calls as the manual endpoints,
   as the administrator, with an idempotency key made of the schedule's
   revision and run number. The preview digest is recorded before the
   apply. A crash between a start and its recording therefore replays the
   original start. A failed or cancelled job, or a preview that changed
   before it was applied, ends the run with `last_error`. Every run ends
   with `storage.cas_reclaim_schedule.finished`.
4. **Same safety.** Selection, fences and removal are those of a manual
   reclamation: the 24-hour age floor, integrity status, journal
   checkpoints, reference columns and inode checks.
5. **Cadence.** After a run the schedule is due after its interval, or at
   once if the preview left more objects. Replacing the schedule resets
   its phase; a run already started continues as ordinary jobs.

## Consequences

- Staging-file reclamation (ADR 0076) is not scheduled by this change.
- The worker reads the storage root and journal checkpoints only for a step
  that needs them.
