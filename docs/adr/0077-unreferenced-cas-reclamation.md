# 0077: Reclaim unreferenced CAS objects behind an inode and database fence

Status: accepted. Item 1 is implemented in `blob.Put`. Items 2 to 5 are
implemented by `POST /api/v1/maintenance/cas-reclamations`, the
`storage.cas_reclaim` integrity job and schema migration 20. Local evidence
only; no Linux or CI replay yet.

## Problem

A tenant's `sha256/` area keeps every object that `Put` linked, whether or not a
reference still names it. Objects become unreferenced when a Maven snapshot or
other mutable reference moves to new bytes, when an upload or proxy fill dies
after `Put` and before its reference commits, and when a retained reference is
finally forgotten. Nothing removes those objects, so disk use only grows.

ADR 0076 removes abandoned staging files. CAS objects are harder, because
references are created in two ways:

- **After `Put`.** A request stores bytes, then commits a reference in a later
  transaction. A duplicate `Put` finds the object already present and returns
  without changing it. If the object is removed between that return and the
  commit, the committed reference names missing bytes.
- **From another reference.** An OCI mount, lifecycle restore, export pin or
  hold reads an existing reference's digest and inserts a new row. It never
  calls `Put`. If the source row disappears and the object is reclaimed between
  the read and the insert, the new row names missing bytes.

"No reference exists right now" is therefore not enough.

## Decision

1. **Every `Put` leaves a fresh inode.** When the link finds an existing
   object, `Put` still verifies the existing bytes, then renames its own freshly
   synced staging file over the CAS name. The object keeps its digest and bytes
   but gets a new file identity and modification time. Integrity checks compare
   digests, not inodes, so readers are unaffected.
2. **Inventory and age fence.** A CAS object is eligible only if a completed
   inventory of the current storage root observed it as a regular file with the
   expected layout, its hash check passed, and its observed modification time is
   older than the longest permitted transfer plus one lease (24 hours and 5
   minutes). By item 1, any `Put` whose reference could still commit happened
   within that window, so it changed the inode after the inventory.
3. **Database fence.** A migration adds `cratectl.cas_reclamations` (tenant,
   digest, recorded time, job) under forced RLS. A trigger on every table whose
   rows name CAS bytes (`artifacts`, `artifact_lifecycle`, `tags`,
   `upload_parts`, export items, hold members) runs on insert and on digest
   update. It takes a shared per-tenant advisory transaction lock. It then
   raises a serialization failure if a reclamation of that digest was recorded
   at or after the inserting transaction's start. The reclaimer takes the same
   lock exclusively for each object. While holding it, the reclaimer:
   - checks that no reference names the digest in the trigger tables, Go
     checksum receipts or a non-terminal sweep's captured items;
   - records the reclamation row and the job's removal intent together,
     then commits before changing storage.
   An insert that raced with removal rolls back and retries. On retry, a `Put`
   recreates the bytes, and a derived reference finds that its source is gone.
4. **Quarantine, then recheck.** After that commit the worker renames the
   CAS name to a `staged/reclaim-TOKEN` name and compares the renamed inode with
   the inventory observation. It unlinks only an identical inode. Otherwise it
   links the inode back. If a newer object already holds the name, it removes
   the quarantined copy, which has identical bytes.
5. **Preview, then apply.** This works like staging reclamation: an
   administrator previews from a completed inventory, applies with the preview
   digest and an idempotency key, and a durable integrity job records each
   file's outcome and a journal tombstone. The job refuses to run while an
   inventory or integrity sweep is in progress, because their findings would
   report reclaimed objects as missing.

## Consequences

- `Put` of existing bytes now writes a new inode instead of discarding the
  staged copy. The cost is a rename and a directory sync. A reader that opens
  the object while it is being replaced retries the open, because the swap is
  always to verified identical bytes.
- Every reference insert takes a shared tenant lock. Only reclamation takes it
  exclusively, so normal writes do not contend.
- Retention, holds and exports keep bytes alive only through rows the fence
  checks. A future table that names CAS bytes must join the trigger set; a
  regression test enumerates digest-bearing tables to enforce this.
- With a configured bucket, the worker deletes the bucket copy after local
  removal. If the request fails, the integrity queue records the failure
  and applies its retry policy. A retry follows the committed intent even
  when the local name is already absent. The result and its journal event
  commit together after the storage operation. See the
  [operator recovery steps](../operator/storage-inventory.md#recover-from-a-bucket-outage-during-removal).
