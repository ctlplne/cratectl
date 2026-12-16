# 0131: Proxy Chef Supermarkets

Status: accepted. Local macOS ARM64 evidence with stock Berkshelf; no Linux
replay yet.

## Problem

GOAL section 5 requires Chef proxies (FMT.CHEF.PROXY) so Berkshelf can
resolve cookbooks from an upstream Supermarket through cratectl's caching,
policy and audit.

## Decision

1. **Universe.** A proxy caches the upstream `universe` under its cache
   policy. It serves the universe with every version's location pointing at
   the proxy, in the same shape as hosted repositories (ADR 0118).
2. **Archives.** A cookbook version listed in the cached universe is fetched
   from the upstream's `download_url`, or from its Supermarket download path
   when the universe gives none. It is cached at the hosted archive path only
   when its `metadata.json` names the requested cookbook and version. Other
   download hosts require a configured download source. Unlisted versions
   answer 404.
3. **Governance.** Denials and review apply when the archive is downloaded.
   The upstream universe still lists a denied version, but Berkshelf cannot
   fetch it.

## Consequences

Supermarket publishes no archive checksums, so the first verified fetch is
what the proxy keeps. Later upstream changes to that version are not
admitted.
