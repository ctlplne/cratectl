# 0217: A RubyGems proxy's versions index withholds what policy withholds

Status: accepted. Local macOS ARM64 evidence with stock RubyGems 4.1.0
against an owned origin and https://rubygems.org; Linux replay pending.

## Problem

A RubyGems proxy rebuilds each `info/NAME` file under current policy, but
passed the upstream `versions` index through unchanged (ADR 0097). RubyGems
4 reads that index for `gem search -r`, so a search through a proxy listed
releases the proxy would refuse to install: a denied release, or under
review one stored but not yet allowed.

## Decision

1. **Withheld releases.** The proxy withholds a release from its index for
   what it holds, by the rule its info files apply to each pinned locator:
   the archive was deleted, its digest is denied, its last fill failed
   within its window, its stored bytes are not the validated advertised
   archive, or, under review, it is stored but not allowed. A release the
   proxy holds nothing for is listed as the upstream lists it; under
   review, as in its info files, it stays listed until its first request
   stores it.
2. **Filtering.** With nothing withheld the stored upstream index is served
   unchanged, as before. Otherwise each line of a gem with withheld
   releases loses them, and a line left empty is dropped; yank markers and
   every other line pass unchanged.
3. **Representation.** The filtered index is streamed from the stored
   upstream index for each request and never stored. Its SHA-256 and size
   are computed once for each pair of upstream index and withheld set and
   remembered (a bounded in-memory cache), so `Repr-Digest`, the ETag and
   `Content-Length` precede the body. An open-ended range (`bytes=N-`),
   which compact index clients send to append to a cached copy, is
   answered from the filtered index; a client whose copy was filtered
   differently detects the digest mismatch and fetches the whole index.
   Policy is re-checked before the headers are sent.

## Consequences

- `gem search -r` through a proxy lists what the proxy would install.
- Each request with withheld releases reads the whole stored index (25 MB
  for rubygems.org in December 2026), once more the first time a pair is
  seen.
- A group's merged index still takes each proxy member's upstream index
  unfiltered.
- Evidence: `TestRubyGemsProxyVersionsWithholdWhatPolicyWithholdsWithStockGem`
  and `TestRubyGemsProxyOfRubyGemsOrgWithStockBundler`. Against the parent
  commit, stock gem search through the proxy listed the denied release.
