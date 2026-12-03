# 0079: Keep CAS bytes a metadata restore may have lost references to

Status: accepted. Implemented with CAS reclamation (ADR 0077). Local evidence
only; no Linux or CI replay yet.

## Problem

CAS reclamation (ADR 0077) removes an object when the metadata database holds
no reference to its digest. A database restored from an older backup lacks every
reference committed after the backup. The bytes those references name are
still in storage, unreferenced as far as the restored database knows, and
become reclaimable after the age rule. Reclaiming them destroys the only copy of
artifacts whose metadata an operator may still recover. GOAL requires that
missing evidence never means safe to delete. The process test
`TestCASReclamationAfterMetadataRestoreKeepsNewerObjects` reproduced this: an
object published after the backup was offered for removal
(`evidence/2026-12-03/cas-restore-7625e96-first-failure.json`).

## Decision

1. **Storage-side journal checkpoints.** The worker keeps
   `TENANT/journal-checkpoints` in the tenant's storage root, beside `sha256/`.
   Each checkpoint records the tenant's newest journal event (sequence and
   chained hash) and a storage-host time taken *before* the transaction that
   read it. Every reference is committed with a journal event in the same
   transaction, and each event's hash chains its predecessor, so a database
   whose journal holds that event with that hash holds every reference
   committed before that time. The file is replaced durably (write, fsync,
   rename, directory fsync) under the tenant journal lock. The worker writes a
   checkpoint about a second after it projects an event, and at least once a
   minute.
2. **Bounded history.** At most 64 checkpoints are kept. Past that, the
   interior checkpoint whose removal leaves the smallest gap relative to its
   age is dropped. The oldest is never dropped, and the spacing grows toward
   the past, so an old backup still finds a nearby matching checkpoint.
3. **Continuity.** Reclamation compares checkpoints, oldest first, with the
   journal. The newest matching checkpoint's time is the *limit*. A later
   checkpoint that does not match means the journal diverged, as after a
   restore.
4. **Permanent divergence record.** When the worker finds a divergence, it
   records `{restore_point_ns, detected_ns, sequence}`, where the restore point
   is the limit, and restarts checkpoints from the journal now in use. Up to 16
   divergences are kept; past that the two oldest merge into one interval
   covering both.
5. **Exclusion.** A reference committed at time T names bytes last stored no
   earlier than one transfer window (24 hours 5 minutes) before T. This holds
   for references created from another reference too: their source existed at
   the backup, or was itself created after it. So an object is excluded when its
   observed modification time is
   - within a recorded divergence, from one window before the restore point
     to its detection: `metadata_restored`
   - not older than the limit by a window, and the journal diverged but the
     divergence is not yet recorded: `metadata_restored`
   - otherwise not older than the limit by a window:
     `after_journal_checkpoint`
6. **Every decision point.** The preview and admission read the checkpoints
   from the current storage root; the plan reports `journal_continuity`. The
   worker reads them again before each object, from the same root the job
   previewed, and retains an object that is now excluded with that reason as
   its outcome. A malformed or substituted checkpoint file fails closed.

## Consequences

- A restore from an older metadata backup cannot make bytes stored after the
  restore point reclaimable. Older orphans remain reclaimable.
- No checkpoint means nothing is proven: until the worker records its first
  checkpoint, every object is `after_journal_checkpoint`. Protection starts with
  that checkpoint.
- References committed after the newest checkpoint and lost before the next
  are not detected. With the worker running this is about a second, and at most
  a minute; while no worker runs it is the whole time. A restored database that
  reaches the same newest event as the last checkpoint extends that checkpoint.
- An object stored again after a divergence was detected is judged by its new
  modification time.
- Checkpoint times come from the storage host's clock, as object modification
  times do. A clock stepped backward delays new checkpoints until it passes the
  newest recorded time.
- Restoring storage from an older backup than the database leaves checkpoints
  the database still matches; this is not a divergence.
- Only the local filesystem object store exists in this checkout.
