# 0191: Schedule tiering

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Versity Gateway 1.12.0 and stock curl. No Linux replay yet.

## Problem

Tiering moved old local copies to the object store only when an
administrator asked (ADR 0136), so local disks filled between requests.
Operators expect a tier policy to apply itself.

## Decision

1. **Schedule.** `PUT /api/v1/maintenance/tier-schedule` sets the tenant's
   schedule: the age a local copy must reach (`older_than_days`), how many
   copies one run moves (`limit`), the interval (an hour to 30 days) and
   whether it is enabled, at its expected revision. `GET` reads it with its
   last run. An enabled schedule is due at once; each change is journaled.
2. **Authority.** The schedule runs as the administrator who configured it.
   A run whose administrator's credential no longer authenticates disables
   the schedule (`schedule_authorization_unavailable`) instead of running.
3. **Runs.** A worker claims a due run by moving the schedule's next run an
   interval ahead, then moves copies as manual tiering does: each only after
   the object store confirms it holds the object at its size, and only if it
   was not stored again since it was listed. The run's counts, bytes and
   digests are recorded on the schedule and journaled as
   `storage.tier.evicted`, with the schedule's revision.
4. **Object store.** Workers need the registry's `--object-store-config`
   (DEFECT.0207). A worker without it records `object_store_required`.

## Consequences

Local disks keep only copies younger than the schedule's age, apart from
what one run's limit leaves for the next. A worker that crashes mid-run
leaves the rest to the next interval. Storage classes inside the bucket
remain the provider's lifecycle rules.
