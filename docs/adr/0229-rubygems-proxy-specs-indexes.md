# 0229: RubyGems proxies serve Marshal specs indexes for search

Status: accepted. Local macOS ARM64 evidence with stock RubyGems 3.0.3 and
4.1.0; Linux replay pending.

## Problem

A RubyGems proxy served the compact index (`versions`, `info/NAME`), the
legacy dependency API and archives, but not the Marshal specs indexes
(`specs.4.8.gz`, `latest_specs.4.8.gz`, `prerelease_specs.4.8.gz`).
RubyGems 4 reads a source's compact index for `gem search`, while earlier
RubyGems reads the Marshal indexes, falling back silently when a source
lacks them. With Ubuntu 24.04's RubyGems 3.4, `gem search -r` through any
proxy therefore listed nothing, and the filtered-search journey of ADR 0217
failed on Linux CI, where it found no `words` releases.

## Decision

1. **Derived from `versions`.** A proxy answers the three Marshal indexes
   from the same stored `versions` index it serves, read line by line: each
   line's releases are added, a `-VERSION` marker yanks one, and the
   releases the proxy withholds for what it holds (ADR 0217) are left out.
   `specs` lists released versions, `prerelease_specs` prereleases and
   `latest_specs` the newest released version of each name and platform,
   as a hosted repository's indexes do.
2. **Bounded.** Deriving rubygems.org's indexes (about 1.8 million
   releases) took 600 MB of heap, so a proxy derives them only from an
   upstream listing at most 262,144 releases and otherwise answers `503`
   with `rubygems_specs_budget`, after reading no more of the index than it
   takes to pass the bound. The response also stays within the native
   metadata budget.
3. **Checked like other proxy reads.** The stored index is re-checked under
   current policy before headers are sent, and the response is private and
   revalidated on each use.

## Consequences

- RubyGems before 4 searches private and other modest upstreams through a
  proxy, with the same releases the compact index would list.
- `gem search` with RubyGems before 4 through a proxy of rubygems.org lists
  nothing; RubyGems 4 searches it through the compact index. Installs use
  the compact index with every client and are unaffected.
