# 0076: Reclaim abandoned local staging files only by recorded identity

Status: proposed. Not implemented. Recorded at `fa5c702` from local crash evidence.

## Problem

The local object store writes every incoming object to
`TENANT/staged/upload-TOKEN` before it links the verified bytes into
`TENANT/sha256/`. A successful or failed `Put` removes its staging name on
return. A killed process cannot run that cleanup. The `c1e998e` and `eb1dce1`
crash replays left one partial archive file in `staged/` after a `cratectld`
process was killed mid-fill. That file is never an artifact reference, and the
storage inventory job counts it as a temporary file. Nothing removes it, so
repeated crashes slowly consume disk.

## Why age alone is unsafe

`staged/` also holds durable files that look the same:

- A repair source supplied by an operator stays at `staged/upload-TOKEN` until
  its repair job installs it. Repair job progress records the source name and
  file identity.
- When a repair replaces corrupt bytes, it first links the old inode to a new
  `staged/upload-TOKEN` backup so the original evidence survives. The job
  records only the backup's file identity and size, never its name. The backup
  is created before PostgreSQL records the installation. If the worker dies in
  between, an unrecorded retained backup remains, and nothing on disk tells it
  apart from an abandoned partial upload.

A reclaimer that deleted old `upload-*` files would therefore destroy repair
evidence. Name patterns, sizes and modification times cannot settle it.

## Decision

1. Record before creating. Every path that intends a durable staging file
   (repair source acceptance and retained repair backups) records its exact
   staging name in PostgreSQL before it creates the file. The record lives in
   the same transaction that admits the repair step. A crash then leaves either
   no file or a file named by a durable record.
2. Treat everything else as transient. A staging file is reclaimable only if
   all of these hold:
   - its name matches `upload-[A-Za-z0-9_-]{43}`
   - no repair job, in any state, names it or records its file identity
   - the inventory job observed it at least once, with the same file identity
     and size, and it is older than the longest permitted transfer
     (`--transfer-timeout`, at most 24 hours) plus one proxy lease
3. Preview, then apply. A tenant administrator previews the exact entries (name,
   file identity, size, observed time) through the jobs API and CLI. Applying
   stores an idempotent job whose progress holds that preview digest. Each
   removal rechecks identity and references immediately before `unlink`. The
   job journals a tombstone (name, identity, size, reason) for each file it
   removed and records skipped entries with their cause.
4. Removing an active writer's file must stay safe. If a still-running `Put` loses
   its staging name, its later link step fails and the fill records a retryable
   failure. No reference can point at a staging path, so reclamation can never
   remove published bytes.

## Consequences

Item 1 changes the repair worker and needs crash tests between backup creation
and recording before any reclamation code ships. Until both exist, operators
should treat `temporary_files` in inventory results as possibly holding repair
evidence and must not delete staging files by hand. This record covers the
local filesystem object store, the only object backend in this checkout.
