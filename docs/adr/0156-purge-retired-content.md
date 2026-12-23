# 0156: Purge retired content so its bytes can be collected

Status: accepted. Local macOS ARM64 evidence; no Linux replay yet.

## Problem

Lifecycle deletion and retention retire content: native views hide it, and
an administrator can restore it from the retained bytes. CAS reclamation
(ADR 0077) removes only bytes that no reference names, and a retired
artifact keeps its row. So retired content was never physically collected,
and disk use only grew.

GOAL section 7 requires deletion and garbage collection to consider these
together:

- live references, retention rules and holds;
- pending transfers and leased uploads;
- release manifests and remote replicas;
- concurrent publishes.

It also requires destructive maintenance to be previewed, to leave an
auditable tombstone, and to be safely restartable.

## Decision

1. **Purge marks; it does not delete rows.** A purge sets `purged_at` on
   the lifecycle record of retired content. The artifact row and its
   lifecycle record stay as the tombstone: path, digest, size, retirement
   and purge times, reason and actor, with the purge in the journal.
   Migration 22 adds the column and a check that only retired content can
   be purged.
2. **Purged content is final.**
   - Restore and new holds are refused with `410 artifact_purged`. An
     existing hold can still be released.
   - The coordinate stays closed: republishing its path is refused as for
     any retired coordinate, so a version never later names other bytes.
3. **Selection.** `POST /api/v1/repositories/NAME/purges` (administrators)
   previews, in path order and bounded to 1,000 targets, retired content
   that meets both of these:
   - it has been retired for at least `retired_seconds` (at least one hour,
     during which restore remains possible);
   - no hold protects it (lifecycle, case or matter).

   Held and recent retirements are counted as skipped.
4. **Apply.** An apply names the preview's digest and an Idempotency-Key.
   One journaled transaction does all of the following:
   - re-derives the plan;
   - refuses a changed one (`409 purge_changed`);
   - marks each target only if it is still retired, unpurged and at its
     previewed revision, bumping that revision.

   An interrupted apply changes nothing and can run again; a replayed key
   returns the recorded result.
5. **Collection.** CAS reclamation no longer counts a purged artifact row or
   lifecycle record as a reference. Its other fences are unchanged: the
   inventory, the object age, every other reference column, release
   manifests and the per-tenant reference fence. So bytes that a live
   artifact elsewhere, a hold, an export, an upload or a release still
   names are kept.
6. **Scope.** Hosted repositories other than OCI. OCI bytes are also named
   by tag bindings and by image blob rows, so OCI needs reachability
   collection, which is not part of this decision.
   ADR 0244 later added it.

## Consequences

- **Order of operations.** Physical collection is two operator steps:
  purge, then CAS reclamation. Each is previewed and journaled.
- **Replicas and releases.** A replica's copies are its own, so a source's
  purge never removes them, and with mirror deletion the replica retires
  them. Bytes a release names outlive a purge (ADR 0135).
- **Purging a replica's own copies.** Purging retired copies on a replica
  is an administrator's decision. If the source later presents such a path
  again, the replica keeps it retired, as for any copy an administrator
  deleted (ADR 0109).
- **Not covered yet.** Proxy caches are open. ADR 0165 added scheduled purges
  and ADR 0244 container images.
