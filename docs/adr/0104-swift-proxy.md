# 0104: Proxy remote Swift registries by verified release

Status: accepted. Local macOS ARM64 evidence with stock SwiftPM (Apple Swift
6.4); no Linux replay yet.

## Problem

GOAL requires Swift proxies (FMT.SWIFT.PROXY). A remote Swift registry
(SE-0292, API version 1) answers release lists, release metadata with the
source archive's checksum, manifests and archives. SwiftPM trusts the
checksum it is served and records it in `Package.resolved`. A proxy must
serve only releases whose bytes match the remote's checksum and pass the
rules a hosted repository applies to a publication. It must keep serving
them when the remote is down, never let the remote change them, and apply
current policy to every answer. GOAL 4.1 keeps signature verification in
scope.

## Decision

1. **Endpoint.** A repository with `format: swift` and `mode: proxy`
   answers at the hosted addresses (ADR 0082). Its upstream URL is the
   remote registry's base. Toward the remote it sends the configured
   upstream credential, or nothing.
2. **Catalogs.** A package's release list is fetched through the shared
   fenced retrieval lease and cache policy and kept as a catalog at
   `swift-catalog/SCOPE/NAME`. It keeps at most the native version limit of
   strict SemVer versions. Releases the remote marks with a `problem` are
   dropped. Release URLs in the remote's list are ignored.
3. **Release fill.** Reading a listed release fills it as a publication is
   accepted:
   - The remote's release metadata must name the identity and version and
     carry exactly one `source-archive` resource of type `application/zip`
     with a SHA-256 checksum. A signed release is cached only when the
     proxy's signature policy names roots it verifies under (ADR 0160);
     otherwise the fill fails with `upstream_swift_signature_untrusted`, or
     `upstream_swift_signature_invalid` when it does not verify. An
     unverified signature is never served as if it were trusted.
   - The archive must have exactly the checksum's bytes; other bytes fail
     with `upstream_integrity_failure`.
   - The archive is inspected with the publication rules (ADR 0082) and
     cached at the hosted path. Manifests come from that inspection, not
     from the remote's manifest endpoint.
   - Publisher metadata is kept only when it passes the publication rules.

   The completing transaction validates the release again and refuses a
   different digest for a cached release.
4. **Immutable releases.** A cached release is never fetched again. A
   remote that later serves other bytes can neither replace nor withdraw it.
5. **Listings.** Versions come newest first from the catalog. A release is
   withdrawn when its cached archive is denied or deleted, its fill failed
   within the retry window, or its fill failed verification and nothing was
   ever cached. SwiftPM does not fall back to an older release by itself,
   so such a release stays withdrawn until a later fill succeeds. Under
   required review, and while the catalog is served stale because the
   remote is down, only cached releases the caller may consume are listed.
   A direct release read still fills an unlisted release, so it can be
   assessed or retried. Denial answers `403` and deletion `404`.
6. **Serving.** Release metadata, manifests, archives and identifier lookup
   work as in a hosted repository, over the cached releases and current
   policy. Identifier lookup answers from cached releases only.
7. **Offline service.** Catalogs are served within the configured fresh and
   stale windows when the remote fails. Cached releases are always served.
   An uncached release is unavailable.
8. **Read-only.** Publication answers `405`. `POST /login` is treated as a
   read on every Swift repository, so a reader's stock
   `swift package-registry login` works against hosted repositories, groups
   and proxies. A proxy cannot be a group member (ADR 0103).

## Consequences

- Signed remote releases cannot be proxied until Swift release signatures
  are verified.
- A remote whose archive downloads redirect outside the configured upstream
  cannot be proxied.
- A release the remote yanks after it was cached stays available until an
  operator denies or deletes it.
- Replication and proxy group members are not implemented.
