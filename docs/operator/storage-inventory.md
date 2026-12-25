# Account for retained filesystem bytes

An inventory walks this tenant's supported local filesystem layout, checks all
observed regular CAS objects, and checks an immutable snapshot of current artifact
and retained upload-part references. It includes unreferenced CAS files, staged
files and legacy uploads. It never edits or deletes an artifact byte.

Use a tenant administrator credential. POST `{"page_size":100}` to
`/api/v1/maintenance/storage-inventories` with an 8–128 character
`Idempotency-Key`. `{}` chooses a bounded default page. The response contains a
job ID, storage-root fingerprint and reference snapshot. Reusing the identical
key returns the original response, including after storage or operator settings
change. The dedicated worker runs the job in its integrity lane against the same
runtime PostgreSQL and local object directory.

List inventories and inspect a run:

```sh
bin/cratectl --token-file /private/path/admin.token --path '/api/v1/maintenance/storage-inventories?limit=100'
bin/cratectl --token-file /private/path/admin.token --path /api/v1/maintenance/storage-inventories/JOB_ID
bin/cratectl --token-file /private/path/admin.token --path '/api/v1/maintenance/storage-inventories/JOB_ID/items?area=cas&limit=100&after=0'
```

Follow `next` for job inventory. Entry pages return `more`; advance `after` using
the last item's `ordinal`. Areas are `root`, `sha256`, `cas`, `staged` and
`uploads`. Names have an exact `name_b64` identity and a readable display name.
An unsupported or disappeared entry remains visible. Links are never traversed.
Unexpected nested layouts prevent `supported_layout_accounted`; their children
are not silently treated as checked.

Each item records its observed size, filesystem identity, modification time and
reference counts at the walk. Current artifact/upload-part counts are reported
separately. A file unreferenced during enumeration can become referenced later.
Neither count authorizes deletion. `safe_to_delete` and `security_approval` are
always false. Pending transfers and future hold/replica/retention roots require
their own lifecycle checks before any cleanup exists.

The walk is live, not an atomic volume snapshot. New entries behind completed
cursors may need another run. Metadata-to-hash file replacement or mutation is a
`changed` finding. A different configured root fingerprint fails the run with
`storage_changed`; inspect the storage configuration instead of mixing datasets.
The current fingerprint uses native filesystem identities. Cross-host/restore
identity and non-Unix behavior still require qualification.

Completion is separate from health. The detail response reports enumeration,
supported layout, CAS assessment and reference-snapshot assessment separately.
Missing/corrupt bytes, unsupported entries, changes, limits and timeouts remain
findings. Staged and legacy files have no authoritative expected final digest;
they are counted as unverified and retained. `logical_file_bytes` is a decimal
string summing observed regular-file sizes by pathname. It is not allocated disk
space and can count hard-linked bytes more than once.

Read `/JOB_ID/observations` beneath the inventory path for immutable CAS receipts,
paged by generation using `after`. Read `/JOB_ID/references` for the original
reference snapshot and current-pass results, paged by ordinal. Reference receipt
history remains `/api/v1/jobs/JOB_ID/observations`. Every receipt identifies its
pass and target. A hash cannot approve quarantine or grant serving access.

POST `{}` with an idempotency key to `/api/v1/jobs/JOB_ID/cancel` or `/retry`.
Cancellation preserves committed pages and receipts; the in-flight generation
cannot advance after cancellation is accepted. Interrupted retries resume the
saved cursor. Completed retries recheck the same observed file set and original
reference snapshot in another pass. A new request performs a new walk. Old layout
findings remain part of their original walk after repair.

Operator controls:

| Control | Default and effect |
| --- | --- |
| `--inventory-entry-budget` | 1000000 retained directory entries per inventory |
| `--inventory-directory-entry-budget` | 1000000 entries read to compute one ordered directory page |
| `--integrity-sweep-target-budget` | 100000 reference-snapshot targets; oversized admission rolls back |
| Request `page_size` | 1–1000, within the directory budget; defaults to at most 100 |
| Worker integrity byte/rate/timeout settings | Apply to each CAS or reference check |

Pages retain bounded memory. Finding the next sorted page rescans its directory;
I/O work can grow faster than linearly for large directories. Existing SQL
deadlines and worker leases also apply. Exceeding a budget fails explicitly and
retains partial evidence without claiming completion. Limits are stored in the
run; after an operator adjustment, admit a new run. Production-scale/mixed-host
cost remains unqualified.

Descriptor-rooted publication and readback reject tenant/directory/object links
and special files. A named pipe cannot block the normal integrity-open path.
Worker credentials are checked again after metadata callbacks, and timed-out
attempts stop renewing their leases even if OS I/O stalls.

## Reclaim abandoned staging files

A process killed during an upload or proxy fill can leave a partial
`staged/upload-…` file. Repair sources and retained repair backups live in the
same folder. Remove abandoned files only through this endpoint, never by hand.

1. Run an inventory to completion. Its storage identity must match the current
   root.
2. Preview with a tenant administrator credential:

   ```sh
   printf '%s' '{"inventory":"JOB_ID","reason":"crash leftovers","dry_run":true}' > /private/path/reclaim.json
   bin/cratectl --token-file /private/path/admin.token --method POST \
     --path /api/v1/maintenance/staging-reclamations --body-file /private/path/reclaim.json
   ```

   A file is eligible only when all of these hold:
   - the inventory saw it as a regular file with a generated `upload-` name
   - it is older than 24 hours 5 minutes, the longest transfer timeout plus
     the longest lease
   - no repair job, in any state, names it as a source or recorded backup, or
     records its file identity

   A legacy upload file under `uploads/` (written by the upload protocol that
   predates immutable parts) is also eligible when it has an upload identifier
   name, is older than the same age, and no upload session can still import
   it. A session can import it only while it is active, unexpired, has
   acknowledged bytes and has not yet moved to parts. Such files are excluded
   as `upload_session_active`. Legacy entries carry `"area": "uploads"`.

   The preview lists at most 200 eligible files and counts the rest by reason.
   `more` reports eligible files beyond that batch. `safe_to_delete` stays
   false.
3. If `legacy_repairs` is not empty, those repair jobs predate recorded backup
   names and may have left an unrecorded backup of corrupt bytes. Inspect their
   staged files first.
4. Apply with an `Idempotency-Key`, the exact `preview_digest`, and
   `acknowledged_legacy_repairs` set to exactly the sorted listed IDs. A
   changed preview returns `409 staging_reclamation_preview_changed`; preview
   again.

The integrity worker handles one file at a time. For each file it:

1. rechecks the requesting administrator, repair references and unacknowledged
   legacy repair jobs; for a legacy upload file it locks the session row and
   rechecks that no session can still import it
2. commits the file name as the job's removal intent
3. removes the file only if its identity, size and modification time still
   match the inventory

Results are `removed`, `changed` (kept), `repair_reference` (kept),
`upload_session_active` (kept) or `absent_after_intent`. The last means a removal was in progress when its worker
stopped. Removed and absent files are journalled as `storage.staging.reclaimed`
events. The job view shows the outcomes and omits private requester details.
[Cancellation](#cancel-a-removal-in-progress) stops before the next file.

The endpoint never touches `sha256/`, and touches `uploads/` only as above
(ADR 0078). If a removed name belonged
to a writer that is still running, that writer fails and publishes nothing,
because no reference can point at a staging path. Reclamation does not cover
S3, cross-host roots or native Windows identities yet.

## Reclaim unreferenced stored objects

An object under `sha256/` stays after the last reference to it disappears. This
happens when a fill dies after storing bytes but before recording a reference,
or when a mutable reference moves to new bytes. Remove such objects only
through this endpoint, never by hand ([ADR 0077](../adr/0077-unreferenced-cas-reclamation.md)).

1. Run an inventory to completion against the current storage root. No other
   inventory, integrity inspection or CAS reclamation may be pending; otherwise
   preview and admission return `409 cas_reclamation_busy`.
2. Preview with a tenant administrator credential:

   ```sh
   printf '%s' '{"inventory":"JOB_ID","reason":"crashed fill leftovers","dry_run":true}' > /private/path/cas-reclaim.json
   bin/cratectl --token-file /private/path/admin.token --method POST \
     --path /api/v1/maintenance/cas-reclamations --body-file /private/path/cas-reclaim.json
   ```

   An object is eligible only when all of these hold:
   - the inventory saw it as a regular file at its expected digest path, and
     its latest hash check was `verified`
   - it is older than 24 hours 5 minutes
   - no artifact, lifecycle record, tag, upload part, export, hold or Go
     checksum record names its digest, other than purged retired content
     (see below) and the parts of a finished, cancelled or expired upload
   - the storage journal checkpoints prove that the database held every
     reference that could name it ([ADR 0079](../adr/0079-cas-reclamation-metadata-restore-fence.md))

   Objects with integrity findings are never eligible; inspect them with
   [exact-byte repair](byte-repair.md) instead. The preview lists at most 200
   objects and counts the rest by reason. `safe_to_delete` stays false.
3. Apply with an `Idempotency-Key` and the exact `preview_digest`.

For each object the integrity worker:

1. takes the tenant reference fence exclusively, then rechecks the requester
   and every reference column
2. records the reclamation and the job's removal intent in one transaction
3. renames the object to a `staged/reclaim-…` quarantine name and unlinks it
   only if the inode still equals the inventory observation. Otherwise it
   restores the name.

Every store of existing bytes replaces the object with a fresh inode, so bytes
stored again after the inventory are reported `changed` and kept. Results are
`removed`, `changed`, `referenced`, `metadata_restored`,
`after_journal_checkpoint` or `absent_after_intent`. Removed objects
are journalled as `storage.cas.reclaimed` events.

If a worker stops after deletion but before recording the result, allow
a replacement worker to resume the original job after lease expiry. The
replacement can report `absent_after_intent` for the interrupted object.
That outcome records the earlier removal intent and the absence observed
on retry. The schedule's `last_reclaimed` counts only `removed` results.
For example, a job with one `absent_after_intent` and two `removed`
results reports two. Check the job outcomes and journal together.

### Recover from a bucket outage during removal

With an S3-compatible bucket, the worker removes the local copy first. A
failed bucket request can leave the local file absent while the bucket
still holds it. Read `GET /api/v1/jobs/JOB_ID`. A job in `retry` with
`last_error` set to `reclaim_attempt_unconfirmed` has no confirmed
result for this step. If `target.removing` holds a digest, the worker
has committed its intent to remove that object.

Restore access to the same bucket and prefix. Keep the same local storage
root and object store configuration on every worker. Leave a job in
`retry` to the integrity queue. The worker repeats the bucket delete
even when the local name is missing. If the attempt limit has already
left the job in `failed`, check the cause and submit `{}` with a fresh
idempotency key to `POST /api/v1/jobs/JOB_ID/retry` after recovery.
Use the original job because a new disk inventory cannot see a missing
file. Verify the result for the digest in the job and the journal.
In versioned storage a delete marker may hide older versions. Inspect
the provider's retention settings before estimating space saved.

### Cancel a removal in progress

Send `{}` to `POST /api/v1/jobs/JOB_ID/cancel` with an idempotency key.
Read `GET /api/v1/jobs/JOB_ID` for progress. The response to a replay of
the cancel request reflects the original decision.

For both staging and stored objects, the worker finishes a removal whose
intent it already committed. The file may already be gone. The job stays
in `cancel_requested` while a worker checks that one file, even across a
restart or a bucket retry. The target shows `removing` and
`stop_after_removal`. The worker records the outcome and stops before
the next entry. Check the journal for the final removal and the job for
`cancelled`. Cancellation cannot restore bytes.

If the retry budget runs out first, the job shows `failed`. Restore
storage access. When `target.stop_after_removal` is true, retrying
that failed job opens a fresh attempt budget for the unfinished entry
only. After the worker records its result the stop request is complete.
An explicit retry of an already `cancelled` job can resume later entries.

A scheduled run that observes a cancelled job reports `reclaim_cancelled`.
Cancelling a job leaves the schedule enabled. Disable the schedule
separately to prevent future runs.

### Scheduled reclamation

The worker can run this whole procedure on an interval
([ADR 0170](../adr/0170-scheduled-cas-reclamation.md)). An administrator
sets the tenant's schedule with an `Idempotency-Key`:

```sh
printf '%s' '{"interval_seconds":86400,"page_size":100,"reason":"crashed fill leftovers","enabled":true,"authorize_future_reclamation":true,"run_immediately":false,"expected_revision":0}' > /private/path/reclaim-schedule.json
bin/cratectl --token-file /private/path/admin.token --method PUT --idempotency-key reclaim-schedule-1 \
  --path /api/v1/maintenance/cas-reclamation-schedule --body-file /private/path/reclaim-schedule.json
```

`authorize_future_reclamation` must equal `enabled`, because reclamation
removes bytes. The interval is at least 3600 seconds. `expected_revision`
must be the current revision (0 creates the schedule), and a stale one is
refused with `409 cas_reclamation_schedule_changed`. The schedule records
the administrator and the server's inventory limits.

Each run acts as that administrator. When the run is due, the worker
starts an inventory. When the inventory succeeds, the worker previews and
applies a reclamation of what the preview selects, then records how many
objects the job removed. The schedule is next due after its interval, or
at once if the preview left more objects. `GET` on the same path shows its
`phase` (`idle`, `inventory` or `reclaim`), the run's jobs, `last_run_at`,
`last_reclaimed` and `last_error`. A run that a crash interrupts resumes
the same inventory and reclamation rather than starting others.

If the administrator's credential no longer authenticates as an
administrator, the schedule disables itself with `last_error`
`schedule_authorization_unavailable` and reclaims nothing. Runs are
journaled as `storage.cas_reclaim_schedule.finished`, and stops as
`storage.cas_reclaim_schedule.disabled`.

## Collect retired content

Lifecycle deletion and retention retire content, but the retired row still
names its bytes, so reclamation keeps them and they can be restored. To
collect them, purge the retired content first, then reclaim
([ADR 0156](../adr/0156-purge-retired-content.md)).

1. Preview a purge of one hosted repository:

   ```sh
   printf '%s' '{"retired_seconds":2592000,"max_targets":1000,"reason":"collect releases retired for 30 days","dry_run":true}' > /private/path/purge.json
   bin/cratectl --token-file /private/path/admin.token --method POST \
     --path /api/v1/repositories/NAME/purges --body-file /private/path/purge.json
   ```

   The preview lists, in path order and at most `max_targets`, retired
   content that is not held and that was retired for at least
   `retired_seconds` (at least 3600). It counts the content that it skipped
   before limiting the selection: `held`, `recent`, and `referenced` for a
   file that a [release](releases.md) needs. An early run of such paths cannot
   hide later eligible paths. The preview sets
   `more` when eligible content remains beyond the target limit.
   [Go modules](go-modules.md) require a complete three-path version.
   At the maximum limit of 1,000 paths, one batch can select 333 complete
   versions. If `more` is true after applying the batch, preview the next
   batch and use a new key for it.
2. Apply the same body with `"dry_run":false`, the preview's `digest` as
   `preview_digest` and an `Idempotency-Key`. A change to the selected paths,
   digests or lifecycle revisions cancels the whole batch. On
   `409 purge_changed`, preview again. If a response is lost, retry the
   same request with its original key to retrieve the result.

Purge has permanent consequences.

- Restore and new holds answer `410 artifact_purged`.
- The path stays closed to republication.
- The artifact row and lifecycle record remain as the tombstone.

Reclamation then removes the bytes that nothing else names: no live
artifact elsewhere, hold, export, upload or release.

A container registry shares layers between images, so its purge works from the
top ([ADR 0244](../adr/0244-purge-container-images.md)):

- It takes retired images. An image that a kept index still names is counted as
  `referenced` and waits until that index is purged.
- It takes layers, marked `unnamed`, that no kept image names and that were
  stored or changed more than 24 hours and 5 minutes ago. A push stores its
  layers before its image, so younger ones are counted as `recent`.
- Purge again to reach the images and layers that the last purge set free, or
  let a schedule do so.
- A purged image stays closed. A purged layer may be pushed again.
- A client that skips a layer because the registry had it, just before a purge
  takes it, gets an error for its image. Push again.
- A replica keeps its unnamed layers.

To purge on a schedule instead (ADR 0165), an administrator sets the
repository's purge schedule:

```sh
printf '%s' '{"interval_seconds":86400,"retired_seconds":2592000,"max_targets":1000,"reason":"collect releases retired for 30 days","enabled":true,"authorize_future_purges":true,"run_immediately":false,"expected_revision":0}' > /private/path/schedule.json
bin/cratectl --token-file /private/path/admin.token --method PUT --idempotency-key purge-schedule-1 \
  --path /api/v1/repositories/NAME/purge-schedule --body-file /private/path/schedule.json
```

The schedule records the administrator, whose credential must still
authenticate as an administrator when each run starts, and that
administrator's explicit consent to future purges. The worker
(`cratectld worker`) then runs a purge every `interval_seconds` (at least
3600), selecting and marking exactly as a previewed purge would, as that
administrator, and journals each run as `repository.purge.applied`.
The worker runs another batch immediately only if it purged at least
one path and more eligible content remains. An empty batch waits for
the next interval. Enabled Go schedules require `max_targets` of at
least 3. The worker disables older schedules below that minimum and
records `schedule_target_limit_too_small` in `last_error`.
If the administrator's credential has expired, been revoked or lost the
role, or the repository no longer admits purges, the schedule disables
itself and records why in `last_error`, and nothing is purged. `GET` the
same path to read the schedule, its revision and its last run. To change
the schedule, send its current `revision` as `expected_revision`; a stale
one is refused with `409 purge_schedule_changed`. Run reclamation after
scheduled purges as after manual ones.

### Metadata restores

The worker records the tenant's newest journal event, with its chained hash and
time, in `TENANT/journal-checkpoints` about a second after projecting an event
and at least once a minute. Keep this file with the objects; do not edit it. If
the metadata database is restored from an older backup, its journal no longer
matches the later checkpoints. Reclamation then keeps every object stored from
24 hours 5 minutes before the newest matching checkpoint until the divergence
was detected, and reports them as `metadata_restored`. The worker records the
divergence permanently, emits a `journal_diverged` notice and starts new
checkpoints. Objects stored after the newest checkpoint are reported
`after_journal_checkpoint` until a later checkpoint covers them. Each preview
reports what the checkpoints prove as `journal_continuity`.

References committed after the newest checkpoint and lost before the next are
not detected: keep the worker running, and stop all daemons and workers before
restoring the database.

A request that records a reference in a transaction that began before the
reclamation was recorded fails with `503 stored_object_reclaimed`. Retry the
whole request; an upload stores the bytes again. Reclamation covers the local
filesystem store only.

Use [exact-byte repair](byte-repair.md) to recover retained missing/corrupt
references from an independently retained matching copy. Original inventory and
integrity observations remain immutable. Scheduling/sampling, metadata/provider/
platform repair, retention-driven deletion, S3, consistent backup/restore, complete
operator console and platform/scale qualification remain required.
