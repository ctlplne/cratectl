# 0131: Proxy Chef Supermarkets

Status: accepted. Local macOS ARM64 evidence with stock Berkshelf against a
cratectl upstream and the public Supermarket (`https://supermarket.chef.io`);
no Linux replay yet.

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
   download hosts require a configured download source. A download that
   redirects is followed, at most five hops, only to the upstream or a
   configured download source, with that source's credential; a redirect
   carrying a query needs a source that allows signed queries. The public
   Supermarket redirects every download to its object storage with a query.
   Unlisted versions answer 404.
4. **Origins.** An explicit default port (`:443` for HTTPS) is the same
   origin as none: the public Supermarket writes `download_url` as
   `https://supermarket.chef.io:443/...`.
5. **Revalidation.** The universe is revalidated with the upstream's ETag
   and Last-Modified. The public Supermarket marks it `max-age=0`, so each
   request revalidates; an unchanged universe answers 304 and is not
   refetched.
3. **Governance.** Denials and review apply when the archive is downloaded.
   The upstream universe still lists a denied version, but Berkshelf cannot
   fetch it.

## Consequences

A proxy can be a group member next to hosted repositories (ADR 0119). It
answers only for cookbooks no hosted member owns, so a public cookbook cannot
shadow a private one.

Supermarket publishes no archive checksums, so an archive is checked only
against its `metadata.json`. Archives are cached under the cache policy:
after the fresh window the next download refetches the archive, and a
changed upstream archive replaces the cached one as a new digest with its
own decisions, journaled as a reference replacement.
