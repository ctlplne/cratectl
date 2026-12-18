# 0136: Storage tiers

Status: accepted. Local macOS ARM64 evidence with stock Versity Gateway and
stock curl; no Linux replay yet.

## Problem

GOAL section 3 lists storage tiers among lifecycle policies (REPO.TIERS).
With an object store (ADR 0132), artifact bytes can live in a fast local
tier, an object-store tier, or both.

## Decision

1. **Tiers.** The hot tier is the verified local cache. The object-store
   tier is the bucket, which holds every object durably. An optional
   `storage_class` (such as `STANDARD_IA`) is set on every bucket copy, so
   the provider's storage tiers and lifecycle rules apply.
2. **Moving bytes down.** `POST /api/v1/maintenance/tiering` with
   `older_than_days`, `limit` and `dry_run` previews the local copies stored
   (or last restored) before the cutoff, oldest first. Applying it with an
   Idempotency-Key removes each local copy only after the bucket confirms it
   holds the object, and journals `storage.tier.evicted` with the digests.
   Without an object store, tiering is refused.
3. **Moving bytes up.** A read of an evicted object restores and verifies
   the local copy (ADR 0132). Restoring gives the file a fresh timestamp, so
   frequently read objects stay hot.

## Consequences

Local disks hold the working set; the bucket holds everything. An archived
repository's bytes can also move by repository, whatever their age
(ADR 0187). Integrity checks read the bucket copies of tiered objects
(ADR 0190), and tiering can run on a schedule (ADR 0191). Provider
storage-class transitions follow the provider's lifecycle rules. Versity
Gateway's POSIX backend stores only the STANDARD class, so storage classes
are not exercised locally.
