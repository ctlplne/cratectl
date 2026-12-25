# Retire old versions with a reviewed policy

A retention policy controls which live canonical manifests in one OCI repository
may be retired. Retirement creates the same retained tombstone as native OCI
deletion. It keeps the bytes and history, preserves security decisions and can be
reversed through the existing verified [restore workflow](oci-lifecycle.md).
Other formats [retire their own versions](#other-formats) the same way.
It reports zero reclaimed bytes. Physical garbage collection remains separate.

In the console, open **Storage → Retention**, enter the OCI repository and load
its policies. Create or inspect a policy, preview its complete selection, review
all target pages and approve the run. Inspect its committed outcomes to confirm
retirement. **Inspect lifecycle or restore** opens the current retained-reference
workflow. An uncertain admission keeps its exact approval and request key for
retry; it does not enable a second approval. If you close while waiting, inspect
the policy's run history before creating another run.

Policies require a tenant administrator and apply to hosted or proxy OCI
repositories. Group endpoints do not own these references. Selection uses:

- **Minimum age:** seconds since the manifest reference was first created. This
  is not time since its last download or tag update. The minimum is 60 seconds.
- **Minimum time without a download** (`min_idle_seconds`): keep a version while
  any of its files was downloaded within this time. At least 3600; zero, the
  default, ignores downloads. Time before the tenant's
  [downloads were recorded](downloads.md) does not count, so nothing is retired
  as unused right after an upgrade. A run looks again when it retires each
  version. Hugging Face, machine learning, NVIDIA and VCS repositories do not
  accept this rule, because their versions are not downloaded by their own path.
- **Newest manifests to keep:** the number of newest live canonical manifests
  retained per image name. Ties use the canonical path. Zero disables this rule.
- **Protect tagged manifests:** keep every manifest with a current live tag.
  Disabling protection allows retiring the reviewed tagged targets; their native
  aliases become unavailable until a permitted restore or tag replacement.
- **Enabled:** allow new runs and execution. Disabling or replacing a policy
  stops further effects from jobs admitted under its previous revision.

An active hold, a strong incoming manifest reference and a [release that needs
the file](releases.md#files-that-a-release-needs) always prevent retirement.
Unvalidated legacy manifest metadata requires supported intake repair first.
Referenced layers are retained; policies currently select manifests only.

## Other formats

Hosted repositories of the other formats retire package versions instead of
manifests. The [table of versions](../adr/0155-retention-units.md) says what a
version is in each format; [later](../adr/0204-retention-for-system-packages-boxes-and-modules.md)
[records](../adr/0245-retention-for-maven-and-cargo.md) add more. Git LFS has no
versions and accepts no policy.

- A version of several files, such as a Maven POM with its jars, is kept or
  retired as a whole. A hold on any of its files keeps them all.
- The first publication orders the versions, not the version number. After you
  import old versions late, preview before you approve.
- In Maven, every `-SNAPSHOT` version keeps its own newest builds.
- Retention does not know which packages depend on a version. Use the minimum
  time without a download to keep the versions that somebody still uses.

## Configure and run

The management CLI uses the common API. Save a complete policy in a private file:

```json
{
  "expected_revision": 0,
  "min_age_seconds": 2592000,
  "keep_last": 5,
  "protect_tagged": true,
  "enabled": true,
  "reason": "Keep current releases and at least five versions per image",
  "dry_run": true
}
```

```sh
cratectl --config /private/client.json --method PUT \
  --path /api/v1/repositories/containers/retention-policies/monthly \
  --body-file /private/policy.json --idempotency-key retention-policy-preview
```

Preview does not save a configuration. Remove `dry_run` or set it to false and
apply with an idempotency key. Revision zero creates the policy; replacement
requires its exact current revision from GET on the same path. Configuration
history is immutable and available at `/{name}/history?after=0&limit=50`.

Preview a run by POSTing to that policy's `/runs` endpoint:

```json
{
  "expected_revision": 1,
  "reason": "Review this month's retained manifests",
  "dry_run": true
}
```

Read the returned items, tags, incoming references and eligibility. To apply,
reuse that reason and revision, include the exact returned `evaluated_at` and
`preview_digest`, and remove `dry_run` or set it to false. Apply within five
minutes using a new idempotency key. The server recomputes the complete plan
under the tenant mutation lock. `retention_changed` means a new preview is needed;
no partial plan was admitted. An identical successful request replay returns the
original job without executing another run, even after its preview window ends.

The complete live manifest set is bounded by the operator's native-version
budget, at most 10,000 targets and 8 MiB of retained target metadata. Oversized
plans fail with `retention_budget`; they are not silently truncated. Large-repo
pagination, additional selection rules and production-scale cost remain work.

The console accepts responses up to 4 MiB. For a larger complete preview, use
`cratectl --response-limit 16777216` with the same request. The CLI defaults to
4 MiB and allows an explicit response budget from 1 byte to 1 GiB. A larger reply
fails instead of reporting truncated JSON as success. Retry a mutation with the
identical body and idempotency key to confirm its outcome; changing the response
budget does not change the operation.

Admission returns a maintenance job. The worker must be running. Inspect:

- Policy run history: `/{name}/runs?after=0&limit=50`; continue from the sequence
  prefix of the last returned job ID while `more` is true.
- Run and authoritative counts: `/api/v1/maintenance/retention-runs/{job}`.
- Approved targets and committed outcomes: that run's `/items?after=0&limit=50`;
  continue from the last target ordinal while `more` is true.
- Cancellation and retry: the existing `/api/v1/jobs/{job}/cancel` and `/retry`
  endpoints. Prior outcomes and tombstones remain retained.

Each target transaction rechecks the original administrator credential, current
worker lease, repository/source and policy revision, lifecycle state, age/newest
selection, tags, holds and strong parents. It can skip more targets than the
preview; it never expands the approved set. A changed tag set also prevents
retirement when tagged targets were allowed, so an older approval cannot hide a
new tag binding. Already processed targets never repeat on job retry.

Expired or revoked requester authorization and a changed policy/source stop
further effects. Inspect any earlier committed targets and create a new approved
run with a current administrator credential. Retrying an old job does not replace
its authority. Cancellation stops remaining work after the worker confirms it;
it does not undo prior retirement. Recover a specific retired manifest through
the verified lifecycle restore workflow; current unrelated tags are preserved.

Schema 7 preserves receipts 1–6 and requires controlled maintenance with earlier
registry/worker processes stopped. Earlier runtimes reject it. Clean production
and separate race artifacts pass dedicated stock ORAS/CLI, browser and repeated
real PostgreSQL journeys. That historical checkpoint observed schema 7. Native
replays include controlled schema-6 upgrade, actual process restart, lost-response
retry, cancellation, revoked authority, current-policy restore and proxy/group
tombstone precedence. Nine Chromium workflows cover 56 named automated A/AA
states, including 13 retention states. This does not establish full accessibility,
server scale or release qualification. Other formats, scheduled runs, last-access
rules, legal-hold administration, physical GC, providers/platforms and production
backup/restore remain committed requirements.

The named clean source, artifact hashes, runtime records and limits are retained in
[`retention-checkpoint.json`](../../evidence/2026-10-31/retention-checkpoint.json).

A separate [scheduled-retention workflow](scheduled-retention.md) explicitly
authorizes future captures through API, CLI and console. Dedicated stock ORAS/CLI
real cadence/coalescing, restart, cancellation, credential/policy/source reapproval
and partial-effect worker-kill recovery pass on the named clean production/race
source. Its [schema-8 checkpoint](../../evidence/2026-10-31/retention-schedule-checkpoint.json)
remains a historical observation. The owned primary is now schema 9; the
[current checkpoint](../../evidence/2026-10-31/hold-checkpoint.json) repeats these
retirement journeys alongside hold discovery/history and all schema-2–8 baselines.
Other formats/rules and safe physical GC stay open.
