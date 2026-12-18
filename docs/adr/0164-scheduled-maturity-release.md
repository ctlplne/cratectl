# 0164: Scheduled maturity release

Status: accepted. Local macOS ARM64 evidence with the in-process worker, real
PostgreSQL and stock osv-scanner and syft; no Linux replay yet. Migration 22,
not yet accepted, gains one partial index.

## Problem

A vulnerability policy's `min_age_seconds` holds clean content `unassessed`
until its bytes have been stored that long. An evaluation records the hold,
but nothing evaluated the scan again when the period ended. Only a new scan
result or a policy change did, so held content stayed unserved indefinitely
unless an administrator intervened.

## Decision

1. **Worker duty.** The worker evaluates again, one at a time, each scan
   that an evaluation held for its repository's maturity period. It does so
   as soon as the bytes have been stored for the policy's
   `min_age_seconds`, by the database clock. Due scans are released back to
   back. The duty rests for a poll interval only after a round in which no
   tenant had one due.
2. **Selection.** A scan is due when all of these hold:
   - Its decision is `unassessed`.
   - Its recorded reasons include the maturity hold.
   - The repository's current policy applies to its feed with a positive
     `min_age_seconds`.
   - That period has elapsed since the bytes were stored.

   An evaluation at or after that time cannot hold the scan for maturity
   again, so each hold is released once, whichever clock the holding
   evaluation used. Scans unassessed for any other reason, such as a
   missing SBOM or a failed scan, are never selected. A partial index on
   unassessed scans keeps the search off the rest of the table.
3. **Authority.** The worker applies the repository's policy as written. It
   reads only that policy and the scan, so no actor's grants are involved,
   as with the worker's other tenant duties. Manual decisions are never
   replaced, as with any scan evaluation.
4. **Journal.** Each release is journaled as `artifact.scan.matured` in the
   same transaction. The entry names the repository, the path, the feed,
   and the decisions before and after.

## Consequences

- Held content becomes servable within about one poll interval after its
  period ends, if a worker is running for the tenant. Without a worker it
  stays held, as before.
- A policy change still re-evaluates the whole repository at once. If it
  lengthens the period, the content is held again and released at the new
  deadline.
- The period counts from when cratectl stored the bytes, not from upstream
  publication. Upstream publication times remain future work.
