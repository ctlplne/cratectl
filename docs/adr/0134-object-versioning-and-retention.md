# 0134: Bucket versioning and Object Lock retention

Status: accepted. Local macOS ARM64 evidence with stock Versity Gateway
1.12.0 and stock curl; no Linux replay yet.

## Problem

GOAL section 7 requires object versioning and supported immutable-retention
controls (STORE.VERSIONING, STORE.RETENTION-LOCK) for the object store
(ADR 0132).

## Decision

1. **Configuration.** `require_versioning` requires bucket versioning.
   `retention` (`mode` COMPLIANCE or GOVERNANCE, and `days`) places S3 Object
   Lock retention on every object cratectl stores, and implies versioning.
   `cratectld` refuses to start when the bucket lacks the required
   versioning or Object Lock.
2. **Retention.** Single uploads and multipart uploads carry
   `x-amz-object-lock-mode` and a retain-until date that many days ahead,
   with SHA-256 checksums as Object Lock requires. The store then refuses
   deletion of those versions until the date passes.
3. **Recovery.** With versioning, when the current bucket copy of a missing
   local object fails verification, cratectl lists the object's versions and
   restores from the newest earlier version whose bytes verify.

## Consequences

An overwritten or tampered bucket copy is recovered from a retained
version. Retention periods also bind cratectl's own garbage collection,
which cannot remove retained versions early.
