# 0199: A vouched hosted read is guarded by its own selection

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL; no native
Linux replay yet.

## Problem

A warm read of a hosted artifact took three gated database transactions:

1. the request's own credential and repository read;
2. the artifact's selection;
3. the response guard, which selects the artifact again after its stored
   bytes are verified.

The guard exists because hashing a large object takes time. A policy or
reference change during that time must not be admitted under the earlier
selection. ADR 0007 requires this re-resolution for OCI tags.

Since ADR 0154, an unchanged file the verified-read cache vouches for is not
hashed again. On such a read, the guard re-ran a selection made microseconds
earlier, and its own transaction took longer than the window it closed.

At the standard profile's load, each gated transaction runs the schema
fingerprint gate (ADR 0148), about 0.69 ms of PostgreSQL time. Counted on a
warm generic HEAD, the gate was about 72% of the read's database time.
Each read ran 31 statements, and its three transactions in turn held a
pooled connection for most of the request. Requests queued for those
connections when the database slowed briefly.

## Decision

1. **Snapshot-bound selection.** For a response, a hosted repository's read
   (any format but Go) selects the artifact at the request's own source
   snapshot: the repository's name and source revision from the request's
   repository read. This is the selection the response guard makes. A
   changed source configuration now fails the selection itself
   (`source_configuration_changed`, 503).
2. **Hashing reported.** A verified open reports whether it hashed the
   bytes. It reports no hashing only when the verified-read cache vouched
   for the unchanged file. A just-written file, a first or expired check,
   a changed file and a restored remote object are all hashed.
3. **Guard by need.** The response guard runs unless both hold: nothing was
   hashed, and the read's own selection is the guard's check. That second
   condition means a snapshot-bound hosted read other than Go, through no
   group and no OCI tag, with none of the proxy or format-specific
   selections that have their own guards.
4. **Unchanged elsewhere.** Proxy, group, Go, OCI tag and other
   format-specific reads, and any read that hashed, keep the guard as
   before. ADR 0007's tag re-resolution is untouched.

## Consequences

- A warm hosted read takes two gated transactions instead of three: one
  fingerprint gate, credential check and pooled-connection hold fewer per
  read.
- Between the selection and the response headers there are now only the
  cache's stat and lookup. Before, the guard's own transaction stood
  between them. Policy changes still apply to new requests.
- A read that hashes, however short, still runs the guard. The guard's
  purpose is the hashing window, and the hashing report is exact.

## Evidence

- `TestHostedReadSkipsTheGuardOnlyWhenNothingWasHashed` (real PostgreSQL):
  - a hashed read of a generic file takes three gated transactions, a
    vouched read two;
  - a vouched read selected at a stale source snapshot is refused with 503;
  - forcing the guard on every read fails the test.
- `TestOpenVerifiedHashedReportsOnlyAVouchedRead`: only a vouched read
  reports no hashing.
