# 0198: A proxy fill outlives the reader who started it

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
dnf5 in Fedora 43 and in-process Conda and Go module journeys; no native
Linux replay yet.

## Problem

A proxy answers a request for a file it has not cached only after fetching
and verifying all of it. The fill ran on the request that started it, so a
client that stopped waiting cancelled it (`retrieval_cancelled`). The
client's retries then met the failed fill's short retry window (502), or
restarted the fill from nothing.

A client with a low-speed limit could therefore never receive a file whose
fill took longer than that limit. dnf abandons a transfer that receives
fewer than 1000 bytes a second for 30 seconds. On two amd64 CI runners,
stock dnf5 could not load Fedora 43's 34.7 MB `primary.xml.zck` through a
cold RPM proxy (DEFECT.0208).

## Decision

1. **Outliving fills.** The reader that acquires a fill's lease waits for
   the fill. When it stops waiting, it returns at once and the fill goes
   on. The fill keeps the reader's context values, but not its
   cancellation. The values include what the proxy admitted the fill
   against, such as an RPM data file's checksum, and the request's trace.
2. **Bounds.** The fill keeps the process fill slot the reader took until
   it ends. Through its lease, which it keeps renewing, it counts against
   the tenant's fetch limit. It runs within a 30-minute limit, as RPM fills
   already did. Lease loss, a changed source and the other fences still
   stop it.
3. **Joining.** A later reader finds the live lease and waits on it for up
   to one lease period (`--proxy-lease`, 150 seconds by default). A
   client's retry therefore receives the verified file when the fill
   completes, instead of a refusal or a new fill.
4. **Unchanged.** A fill still publishes nothing partial. An origin that
   stops mid-transfer fails the fill, and no reference or staged bytes
   remain. Failures are recorded as before; a reader's departure is no
   longer one.

## Consequences

- An authorized reader can no longer stop a fill it started by
  disconnecting. A fill it abandons uses the remote's bandwidth and a fill
  slot until it ends. Slots, the tenant's fetch limit and the time limit
  bound it, as they bound a reader that keeps waiting.
- Journeys that asserted a reader's cancellation now assert the opposite.
  The Go module caller journey and the Conda archive journey check that
  the fill completes and serves later readers without another remote
  transfer. The Conda journey keeps its no-partial-publication check for an
  origin that stops mid-archive.
- With a slow remote, dnf's first transfer still gives up, but its retries
  join the fill. Raising dnf's timeout is no longer needed when the fill
  completes within the client's retries.

## Evidence

- `TestRPMProxyFillOutlivesAClientThatGaveUpWithStockDNF`: an RPM proxy
  of a mirror-like origin that serves cacheably but takes four seconds to
  answer for primary metadata. Stock dnf, with its timeout at two seconds,
  installed the package, and the origin was read once for the file.
  Without this change the same journey failed as CI did: dnf's first
  transfer timed out, the fill was cancelled, and three 502s followed.
- `TestGoModuleProxyFillOutlivesCancelledCaller`: a Go module caller
  cancelled while the origin was held returned `context.Canceled`. Its fill
  kept the transfer slot and, once released, published the exact bundle,
  which a later caller received without contacting the origin. Without
  this change the slot was released with the caller.
- `TestCondaProxyInterruptedArchiveDoesNotPublishPartialBytes`: a held
  Conda archive transfer whose client cancelled stayed `fetching` and
  completed, and a later request was served the exact archive without
  another origin transfer. Without this change the retrieval failed as
  `retrieval_cancelled`. An origin that stopped mid-archive still left no
  reference or staged bytes.
