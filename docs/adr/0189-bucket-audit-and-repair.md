# 0189: Audit and repair bucket copies

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Versity Gateway 1.12.0 and stock curl. No Linux replay yet; no production
object store has been exercised.

## Problem

Every committed object is pushed to the object store (ADR 0132), and reads
restore missing local copies from it. Nothing checked the bucket itself: a
bucket copy deleted or replaced outside cratectl stayed broken until a read
needed it, and objects stored before an object store was configured never
reached it. Storage integrity requires finding and repairing both.

## Decision

1. **Audit.** `POST /api/v1/maintenance/object-store/audit` pages through
   the tenant's referenced objects in digest order, up to 1,000 at a time,
   and asks the object store for each copy's size. A copy is present at the
   object's size or, with encryption, at the envelope size under a key ID of
   any length. It is otherwise reported missing or mismatched. The audit
   changes nothing.
2. **Repair.** `POST /api/v1/maintenance/object-store/repair` takes up to
   1,000 digests. As a preview it reports each copy's state; applied with an
   idempotency key it restores each missing or mismatched copy from the
   local copy. The local bytes are hashed first, so a corrupt local copy is
   reported (`local_copy_corrupt`) and never uploaded, and an object without
   one is reported (`no_local_copy`). Repaired copies are sealed under the
   current key when encryption is configured, and confirmed afterwards.
   Digests the tenant does not reference are refused (`not_referenced`).
   Each applied repair is journaled (`storage.bucket.repaired`).
3. **Scope.** The objects are those artifact versions and release VCS
   closures reference, which record their sizes. Administrators only; both
   requests need a configured object store.

## Consequences

Configuring an object store on an existing installation is completed by
auditing and repairing: the audit lists every object stored before, and
repair uploads them. Objects that are referenced only by exports or Go
checksum evidence are not audited here. Bucket objects that nothing
references are left to CAS reclamation (ADR 0135).
