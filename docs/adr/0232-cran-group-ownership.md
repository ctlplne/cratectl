# 0232. Keep a CRAN package with one owner across platforms

## Decision

The first hosted member retaining any archive of a package owns its
case-sensitive name across versions, R series and operating systems.
Namespace ownership can select a different member. Determine ownership
before applying channel, review and lifecycle filters. A source-only
publication reserves the corresponding binary names and vice versa.

A group emits the SHA-256 in the DCF `Path` field. The download URL
identifies the native channel, digest and original filename. Parse and
validate all three before looking up the canonical path. The Windows
and macOS index entries retain the inspected `Built` value. Source
mirrors can supply unclaimed dependencies. Binary requests use only
hosted members.

A mirror transfer can finish after a hosted publication has claimed
the package. Check the group revision, member grants, namespace owner,
retained hosted names and review policy during the final archive read.
A new hosted owner invalidates the earlier mirror selection. The mirror
can retain the object for its own eligible clients.

## Consequences

Operators should publish a package's source and binaries to the same
member. An absent or withheld build leaves a gap in that channel. A
group index considers all retained hosted channels within its existing
row limit to establish ownership. It returns full descriptions only for
the requested channel and enforces the existing output byte limit.

Stock R can retrieve archive bytes for a target platform on another
system. This checks index and download compatibility. Native execution
and ABI qualification require the target operating system.
