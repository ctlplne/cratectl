# 0173: Maturity from upstream publication, and first-request quarantine

Status: accepted. Local macOS ARM64 evidence with stock npm, pip and cargo,
syft and osv-scanner (through the scan agent) and real PostgreSQL. No Linux replay
yet. Schema 22 (unaccepted) gains `artifacts.published_at` and
`native_sources.published_at`.

## Problem

A vulnerability policy's maturity period (ADR 0164) holds clean content
until its bytes have been stored for `min_age_seconds`. A proxy stores a
version when it is first requested, so a package published years ago is
held as if it were new. GOAL section 7 asks for configured age and
maturity rules, enforced across downloads and cache paths, and for
quarantine under an explicit policy.

A second problem appeared while measuring this. With `require_review`, npm
and PyPI proxies withheld every version not yet allowed, including versions
never fetched. No client could ever request one, so nothing could be
assessed: review-required npm and PyPI proxies served nothing.

## Decision

1. **Publication times.** A proxy records the upstream's publication time
   of a version where the upstream's catalog states one. It is kept on the
   version's source (`native_sources.published_at`) and on the stored bytes
   (`artifacts.published_at`). npm proxies take it from the registry's
   `time` map, PyPI proxies from a JSON simple index's `upload-time`
   (PEP 700), and Cargo proxies from a sparse index entry's `pubtime`. A
   time before 2009 or unparsable is ignored. RubyGems' compact index
   states no times, so a RubyGems proxy reads a gem's `created_at` from the
   versions API rubygems.org serves (`api/v1/versions/NAME.json`) when it
   stores the gem. An upstream without that API states no time, and a time
   before 2000 is ignored. A NuGet proxy configured with its upstream's
   registration resource (`nuget_registration`, the `RegistrationsBaseUrl`)
   reads a stored version's `published` from its registration leaf,
   compressed or not; an unlisted version's 1900 is ignored. The time is not part of a
   source's identity or a crate's pin, so existing cached sources keep
   their keys.
2. **An explicit clock.** A policy's `maturity_clock` is `"stored"` (the
   default) or `"published"`. With `"published"`, the period runs from the
   publication time when one is recorded and it is earlier than the stored
   time; otherwise from the stored time. The hold's reason names the clock.
   The scheduled release (ADR 0164) uses the same clock.
3. **Trust is opt-in.** A backdated publication time shortens a hold, so an
   operator opts in per policy for upstreams they trust for this.
4. **First-request quarantine.** In a review-required npm, PyPI, Cargo, RubyGems or NuGet proxy, a
   version or file whose bytes are not yet stored is listed. Its first request stores the
   bytes for assessment and is refused. A version whose stored bytes are
   denied or not yet allowed is left out of package metadata, so clients
   select an allowed version. This is Sonatype Firewall's quarantine with
   policy-compliant component selection. Unassessed bytes are still never
   served.

## Consequences

- npm, PyPI, Cargo, RubyGems and NuGet record publication times so far.
  Maven can follow.
- First-request quarantine is implemented for npm, PyPI, Cargo, RubyGems
  and NuGet proxies. A NuGet proxy's flat-container index lists a version
  never stored, under the proxy's own review; a group that requires review
  still lists only allowed versions. A RubyGems proxy's `info` file lists a release never stored
  under any source revision. It serves the upstream `versions` index under
  review too, since stock gem needs it to use the compact index. Before
  this, a review-required RubyGems proxy refused that index, so stock gem
  fell back to the Marshal indexes and could install nothing.
  A Cargo proxy's sparse index lists a version whose crate was never
  stored, and leaves out one whose stored crate is not yet allowed. A crate
  stored under an earlier source revision stays unlisted until a download
  rebinds its bytes in the current revision. Other
  review-required proxies keep their current selection rules until
  measured.
- A client asking for a version's tarball before its first assessment gets
  a refusal, so a build fails once and succeeds after the version is
  allowed.
