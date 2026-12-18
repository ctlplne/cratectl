# 0164: Scheduled re-evaluation

Status: accepted. Local macOS ARM64 evidence with the in-process worker, real
PostgreSQL and stock osv-scanner and syft; no Linux replay yet. Migration 22,
not yet accepted, gains a waiver column and three partial indexes.

## Problem

An evaluation applies the policy, waivers and intelligence age current at
that moment. Three of those inputs change with time alone:

- A maturity period (`min_age_seconds`) ends.
- A waiver expires.
- A feed's current snapshot ages beyond the feed's `max_age_seconds`.

Only a new scan result or an administrator's change evaluated scans again.
Content held for maturity therefore stayed unserved. An expired waiver kept
suppressing its finding, and content stayed allowed against stale
intelligence, contrary to the documented policy.

## Decision

1. **Worker duty.** The worker evaluates scans again as soon as one of those
   times has passed, by the database clock. It applies the repository's
   policy as written. It reads only that policy and the scans, so no
   actor's grants are involved, as with the worker's other tenant duties.
   Due work is done back to back. The duty rests for a poll interval only
   after a round in which no tenant had any due. Manual decisions are never
   replaced.
2. **Maturity.** It selects one `unassessed` scan at a time whose recorded
   reasons include the maturity hold, once the period has elapsed since the
   bytes were stored. A later evaluation cannot hold the scan for maturity
   again, so each hold is released once, whichever clock the holding
   evaluation used. Scans unassessed for other reasons are never selected.
3. **Waivers.** A waiver that has expired and is not yet applied selects up
   to 100 scans at a time: those evaluated before the expiry whose reasons
   name the waiver as suppressing a finding. The worker then marks the
   waiver applied. Replacing a waiver clears the mark.
4. **Staleness.** When a feed's current snapshot is older than the feed's
   limit, the worker selects up to 100 scans at a time that were allowed
   against that feed before the snapshot went stale. Evaluated again, they
   become `unassessed`, as an evaluation at that time would make them,
   until a newer snapshot is imported and they are rescanned. Denied scans
   stay denied.
5. **Journal.** Each batch is journaled in its transaction, as
   `artifact.scan.matured`, `vulnerability.waiver.expired` or
   `intelligence.snapshot.stale`.
6. **Cost.** Partial indexes cover unassessed scans, allowed scans by feed,
   and waivers not yet applied. Once a hold, waiver or snapshot is handled,
   polling finds nothing more to do.
7. **New snapshots rescan.** The scan agent's queue offers requested scans
   first, then completed scans made against an older snapshot than the
   feed's current one. So importing a snapshot rescans what was assessed
   without a rescan request. A completed scan keeps its decision until its
   new result arrives. A rescan request, by contrast, makes every scan
   pending at once. Failed scans are not offered again until requested.

## Consequences

- Held content is served, and expired waivers and stale intelligence take
  effect, within about one poll interval of their time, if a worker runs for
  the tenant. Without a worker, decisions change only as before.
- A feed that goes unimported past its limit makes the content it allowed
  unavailable until a newer snapshot is imported and the content rescanned.
  This is the documented fail-closed policy, now applied on time; the feed
  status reports the staleness.
- Importing a newer snapshot still does not evaluate existing scans; rescan
  them, as before.
- The maturity period counts from when cratectl stored the bytes.
  Upstream publication times remain future work.
