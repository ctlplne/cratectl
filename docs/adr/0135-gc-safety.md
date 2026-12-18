# 0135: Garbage collection keeps released bytes and reclaims bucket copies

Status: accepted. Local macOS ARM64 evidence with stock Versity Gateway and
stock curl; no Linux replay yet.

## Problem

GOAL section 7 requires garbage collection to consider live references,
retention, holds, pending transfers, leased uploads, release manifests,
remote replicas and concurrent publishes together (STORE.GC-SAFETY). CAS
reclamation (ADR 0077) covers references, holds, uploads, exports, transfer
age and concurrent publishes, with a preview, an apply step, tombstones and
restartable jobs. Two gaps remained: release manifests name exact bytes
that must outlive their artifact rows, and the object store (ADR 0132)
kept the bucket copies of reclaimed objects forever.

## Decision

1. **Release manifests are references.** Reclamation treats every digest in
   any release manifest as live. A trigger on release creation takes the
   same tenant fence lock as other reference inserts. It refuses, as a
   serialization failure, a manifest naming bytes that were reclaimed while
   the transaction was open.
2. **Bucket copies.** When the reclaimer removes an object locally, or
   finds it already removed on a retried attempt, it deletes the bucket
   copy. With versioning this writes a delete marker, and retained versions
   stay until their retention ends. A concurrent `Put` of the same bytes
   links its local copy before checking the bucket. So if the object exists
   locally again after the delete, the reclaimer pushes it back, and no
   committed reference ends up without a durable copy.
3. **Remote replicas** read through their sources' feeds and keep their own
   references, so a source's reclamation never removes a replica's bytes.
   Retention and holds keep bytes alive through the fenced lifecycle and
   hold tables.

## Consequences

Released bytes survive the purge of their artifact rows. The bucket
shrinks with local reclamation, subject to Object Lock retention. Workers
run reclamation, so a separate `cratectld worker` takes the registry's
`--object-store-config`; until DEFECT.0207 it could not, and reclaimed bytes
stayed in the bucket.
