# 0190: Integrity checks read the bucket copies of tiered objects

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Versity Gateway 1.12.0 and stock curl. No Linux replay yet.

## Problem

With an object store, the local tier is a verified cache (ADR 0132), and
tiering removes local copies the bucket holds (ADR 0136). Integrity sweeps
and sampling (ADR 0015, ADR 0025) hashed local copies only, so every tiered
object was reported missing: a false finding for healthy storage, and no
evidence about the copy that actually keeps the bytes.

## Decision

1. **Where the object is kept.** When an object's local copy is absent and
   the checking process has an object store, the check reads the bucket
   copy instead: paced like a local read, opened with the keyring when
   sealed, and hashed against the reference's digest and size.
2. **Results.** An intact copy is `verified`. A copy with other bytes, or
   one the keyring cannot open, is `corrupt`; an absent copy is `missing`.
   Nothing is restored: the check observes and leaves the local tier as it
   was.
3. **Workers.** Workers run the checks, so they need the registry's
   `--object-store-config` (DEFECT.0207). Without an object store a missing
   local copy is still `missing`.

## Consequences

Integrity sweeps and sampling cover tiered objects where their bytes live.
A sweep of tiered content reads it from the bucket at the worker's pacing,
with the object store's transfer costs.
