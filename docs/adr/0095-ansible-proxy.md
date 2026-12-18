# 0095: Proxy Galaxy v3 sources by pinned digest

Status: accepted. Local macOS ARM64 evidence with stock ansible-galaxy
(ansible-core 2.22.1) against an owned Galaxy v3 origin. No Linux, CI or
public Galaxy replay yet.

## Problem

GOAL requires Ansible proxies (FMT.ANSIBLE.PROXY). A Galaxy v3 source lists a
collection's versions in pages
(`GET v3/collections/NS/NAME/versions/?limit&offset`). The list does not give
artifact digests. Each version has a detail
(`GET v3/collections/NS/NAME/versions/V/`) with the artifact's SHA-256, size,
`download_url` and dependencies. `ansible-galaxy` picks versions from the
list, reads the chosen versions' details, and checks the SHA-256 of each
download.

The list, details and pagination links all come from the source, and so does
the download URL, which may point to another host. A proxy must not serve
bytes the detail did not advertise. It must not send the source credential
outside the configured source. It must keep serving admitted bytes when the
source is down.

## Decision

1. **Admitted version list.** For each collection, the proxy reads the list
   at `ansible-catalog/NS/NAME`, through the shared fenced retrieval lease
   and cache policy.
   - It asks for each page with its own `limit=100` and an `offset` it
     computes. `upstream.Endpoint.GetPage` builds only that query. The
     source's `links` are never followed. A redirect is followed, at most
     three times, only inside the source and only when it keeps exactly that
     query, as Galaxy NG (galaxy.ansible.com) moves `v3/collections/` to its
     distribution's path; any other redirect fails the fill.
   - Each page is strict, bounded JSON (4 MiB). Every page must report the
     same `meta.count`, and an empty page before the count is reached fails
     the fill.
   - At most the native version limit, and never more than 10,000 versions,
     are admitted.
   - Versions that are not canonical SemVer are skipped. The list is stored
     sorted and without duplicates.
2. **Admitted details.** A version's detail is fetched only when a client
   asks for that version, and only if the admitted list contains it. It is
   stored at `ansible-version/NS/NAME/VERSION`, bound to the list generation
   the request admitted. The detail must:
   - name the same namespace, collection and version;
   - give `artifact.filename` as `NS-NAME-VERSION.tar.gz`;
   - carry a lowercase SHA-256 and a size between 32 bytes and 128 MiB;
   - declare at most 100 dependencies under the manifest rules.

   The download URL is resolved as ansible-galaxy resolves it: it must be
   absolute or path-absolute, and is resolved against the source URL. The
   result must lie inside the configured source or a configured download
   source, with the same scheme, host and path prefix and no query.
   Otherwise the detail fill fails (`upstream_download_outside_source`). The
   version is then unavailable, and is hidden from the list for the failure
   retry window.

   The artifact is fetched through the shared delivery path: a redirect is
   followed, at most five times, only into the source or a configured
   download source, each with its own credential, and a redirect with a
   query only into a source that allows signed queries. Galaxy NG redirects
   an artifact to a signed URL on its content path and then to object
   storage; both are configured as download sources with
   `allow_signed_query`, so the source itself never accepts a query.
3. **Pinned locators.** The proxy answers with the hosted repository's
   shapes.
   - Each detail's `download_url` is rewritten to
     `sha256/DIGEST/NS-NAME-VERSION.tar.gz` in the proxy, with the upstream
     SHA-256 and size.
   - The collection's `updated_at` marker names the list digest and the
     listed versions, so client caches refresh when either changes.
   - A download must name a version in the admitted list generation, whose
     admitted detail generation advertises that digest.
4. **Exact bytes.** A cache fill streams the artifact into the content store
   with the advertised digest as the expected digest, and checks its size.
   It then inspects the artifact with the hosted rules (MANIFEST.json,
   FILES.json, contained members). The manifest's namespace, name, version
   and dependencies must equal the detail's.
   - Different bytes fail the fill with `upstream_integrity_failure`.
   - Different manifest identity or dependencies fail it with
     `upstream_ansible_binding_changed` and answer `409`.

   Nothing is cached in either case. The retrieval completes in the same
   transaction that re-checks the list, the detail and the binding.
5. **Policy.** Current digest denials, lifecycle deletion and required
   review apply to lists, details and downloads.
   - A version whose detail is not admitted yet has no known digest. It is
     listed unless review is required.
   - A denied digest answers `403` for its detail and download.
   - Under review, only allowed, cached versions are listed or described.
   - A failed or negative artifact fill hides that version until its retry
     window ends.
   - A list with no remaining version answers `404`.
6. **Offline service.** The admitted list, admitted details and cached
   artifacts are served within the configured fresh and stale windows when
   the source fails, after a restart too. An uncached artifact is
   unavailable.
7. **Read-only.** A proxy refuses publication with `405` and does not list
   all collections (`v3/collections/` answers `404`).

## Consequences

- Sources whose download URLs leave the configured source need a configured
  download source. Public galaxy.ansible.com is proxied with its content
  path and its object storage as signed-query download sources; its
  storage host is Galaxy's to change, and the proxy then fails closed.
- The upstream credential uses the `bearer` and `basic` schemes, or, for
  Galaxy NG and Automation Hub sources that accept only
  `Authorization: Token`, the `token` scheme. Like `cargo-token` for Cargo,
  `token` is accepted only on Ansible proxies, and the operator's credential
  binding must declare the same scheme.
- Proxies may be group members (ADR 0096).
- A source's detached signatures (`signatures`: armored OpenPGP, at most
  eight, each at most 16 KiB) are kept with the admitted detail and passed
  to clients, which verify them against `MANIFEST.json` with their own
  keyring. cratectl does not trust or verify them.
- Deprecation, roles (hosted repositories serve them, ADR 0090), Linux
  replay and replication remain planned.
