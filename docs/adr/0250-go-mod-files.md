# 0250. A go.mod without its version

Status: accepted. Extends ADR 0249.

## Problem

To choose versions, the go command reads the `go.mod` of every version in the
module graph. It downloads only a few of them. A proxy fetched the whole version
each time, because it stores a version's three files together or not at all.
Hugo 0.140 took 25 seconds directly and more than four minutes through the
proxy, which had by then stored 1.3 GB.

## Decision

1. **The document.** A proxy fetches, checks and stores a `go.mod` alone, at the
   internal path `go-mod/`. Like the source's version list, it publishes no
   version and approves none.
2. **When.** Only if the proxy has a checksum authority and asks for no review,
   and holds, retired or purged nothing of that version. Otherwise the version
   itself is read, as before, and its rules decide. In a group this must hold for
   the group and for every member up to the one that answers.
3. **The check.** The checksum database lists a hash for each `go.mod`. The proxy
   verifies it in a signed tree that extends the one it retains. The check
   neither advances that tree nor keeps a proof. If it fails, the version itself
   is read, which checks again and keeps the evidence.
4. **Before serving.** After reading the bytes, one transaction checks grants,
   sources, policy and cache again, and that no member stored the version since.
5. **Fewer round trips.** Connections to a tenant's source or checksum database
   stay open for reuse. They are shared only for the same tenant, address,
   networks and credential. Full tiles of a database are kept in memory, 16 MiB at
   most, once a check that used them succeeded. They are verified on every use.

## Consequences

- With the default four fetch slots Hugo took 98 seconds, and 59 with twelve
  (`--proxy-concurrency 12 --transfer-concurrency 32`). It stored 282 MB. This is
  one run each on one computer.
- A proxy without an authority still fetches whole versions. Nothing would tie
  the `go.mod` to the version that is fetched later.
- An `.info` request still fetches the version.
- The go.mod of a version is served before anyone has decided about the version.
  A tenant that wants to decide first requires review.
