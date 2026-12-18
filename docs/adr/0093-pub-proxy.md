# 0093: Proxy upstream Pub repositories by pinned digest

Status: accepted. Local macOS ARM64 evidence with stock dart 3.14.2; no
Linux or CI replay yet.

## Problem

GOAL requires Pub proxies (FMT.PUB.PROXY). An upstream hosted Pub repository
answers `GET /api/packages/NAME` with a JSON listing of versions. Each version
carries its pubspec, an absolute `archive_url` and an `archive_sha256`. The
listing is mutable and its archive URLs may point to another host. A proxy must
not serve bytes the listing did not advertise. It must not send the source
credential to another host. It must keep serving admitted bytes when the
source is down.

## Decision

1. **Admitted catalog.** The proxy fetches the listing from the configured
   source with `Accept: application/vnd.pub.v2+json`. The fetch uses the
   shared fenced retrieval lease and cache policy. `pubpkg.ParseListing`
   decodes at most 16 MiB of strict JSON; duplicate object names are refused.
   The listing must name the requested package. A version is kept only when:
   - its version is canonical SemVer and appears once;
   - its `archive_sha256` is lowercase hexadecimal SHA-256;
   - its `archive_url` is absolute `http` or `https` and at most 2048 bytes;
   - its pubspec declares the same name and version.

   Other versions are skipped and never advertised. At most 10,000 versions
   and the native version limit apply. The catalog is stored at
   `pub-catalog/NAME`.
2. **Archive URLs.** A version is kept only when its archive URL lies inside
   the configured source or a configured download source: the same scheme,
   host and path prefix, with no query or fragment. Versions hosted elsewhere
   are not advertised. The archive is fetched through the shared delivery
   path: a redirect is followed, at most five times, only into the source or
   a download source, each with its own credential, and a redirect with a
   query only into a source that allows signed queries. Any other redirect
   fails the fill, so a credential never leaves its source.
3. **Pinned locators.** The served listing has the hosted repository's shape.
   Every archive URL is rewritten to `sha256/DIGEST/NAME-VERSION.tar.gz` in
   the proxy repository, with the upstream SHA-256. `archive_sha256`,
   `published` and `retracted` are passed through. `latest` is the newest
   stable version, or the newest prerelease if none is stable. A download must
   name a version and digest in the admitted catalog generation.
4. **Exact bytes.** A cache fill streams the archive into the content store
   with the advertised digest as the expected digest. It then inspects the
   archive with the hosted rules. The inspected pubspec's `name`, `version`,
   `environment` and `dependencies` must equal the advertised ones as
   canonical JSON. Different bytes fail the fill with
   `upstream_integrity_failure`; a different pubspec fails it with
   `upstream_pub_binding_changed`. Nothing is cached in either case. The
   retrieval is completed in the same transaction that re-checks the binding.
   A pubspec mismatch answers `409`, as for Helm proxies.
5. **Policy.** Current digest denials, lifecycle deletion and required review
   apply to listings and downloads. Under review a listing offers only
   allowed, cached versions. A failed or negative fill hides that version
   until its retry window ends. A listing with no remaining version answers
   `404`.
6. **Offline service.** The admitted catalog and cached archives are served
   within the configured fresh and stale windows when the source fails. This
   holds after a restart too. An uncached version is unavailable.
7. **Read-only.** A proxy refuses publication with `405`.

## Consequences

- An origin whose archives live on, or redirect to, another host needs that
  host as a download source. The public pub.dev serves its archives itself
  and is proxied with only the upstream.
- Pub proxies may be group members (ADR 0094).
- Linux replay and replication remain planned.
