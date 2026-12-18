# 0187: Move an archived repository's bytes out of the local tier

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Versity Gateway 1.12.0 and stock curl. No Linux replay yet.

## Problem

Archiving freezes a repository: clients still read it, but nothing changes.
Its bytes are cold, yet they stayed on the local disks until age-based
tiering (ADR 0136) happened to reach them, mixed with the tenant's working
set. Operators retiring a release line could not free its local storage.

## Decision

1. **By repository.** The tiering request accepts `repository`. The
   repository must be archived (`409 repository_not_archived` otherwise),
   and `older_than_days` may then be 0.
2. **Only cold bytes.** The candidates are the local copies of objects that
   the repository's artifacts reference and no artifact of an unarchived
   repository references. Content shared with an active repository stays
   in the local tier.
3. **Same eviction.** Each copy is removed only after the object store
   confirms it holds the object at the expected size, and only if it was
   not stored again since it was listed. Preview, idempotent apply,
   administrator-only access and the `storage.tier.evicted` journal entry,
   now naming the repository, are as in ADR 0136.
4. **Bounds.** One request reads at most 100,000 of the repository's
   objects, a page of 1,000 at a time, and moves at most `limit`. Objects
   already out of the local tier are skipped, so repeated requests make
   progress.

## Consequences

Reads of an archived repository restore and verify each copy on demand, as
for any evicted object. Unarchiving moves nothing back; reads warm the
local tier again. Content referenced only by releases, closures or other
archived repositories counts as cold.
