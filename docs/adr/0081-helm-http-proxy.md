# 0081: Proxy upstream Helm HTTP chart repositories by pinned digest

Status: accepted. Local macOS ARM64 evidence with stock Helm; no Linux or CI
replay yet.

## Problem

GOAL requires Helm HTTP proxies (FMT.HELM-HTTP.PROXY). An upstream
`index.yaml` lists chart versions with archive URLs and a `digest`. The index
is mutable, the archive URLs may be relative or point to another host, and
real indexes are large YAML documents. A proxy must not serve bytes the index
did not advertise, must not send the source credential to another host, and
must keep serving admitted bytes when the source is down.

## Decision

1. **Admitted catalog.** The proxy fetches `index.yaml` from the configured
   source through the shared fenced retrieval lease and cache policy.
   `helmchart.ParseIndex` decodes one YAML document of at most 8 MiB with no
   anchors, aliases, merge keys or extra documents. The document must have
   `apiVersion: v1` and an `entries` mapping of version lists. A version is
   kept only when its metadata passes the hosted bounds, its version is strict
   SemVer (a leading `v` allowed, ADR 0080), its key matches its name and it
   carries a lowercase sha256 `digest`.
   Other versions are skipped and never advertised. At most 20,000 versions
   and the native version limit apply.
2. **Archive URLs.** Helm resolves a relative archive URL against the
   repository URL; the proxy does the same with the configured source. A
   version is kept only when its first URL, without query or fragment,
   resolves inside the configured source or a configured download source
   (same scheme, host and path prefix). Versions hosted anywhere else are
   not advertised. The archive is fetched through the shared delivery path:
   a redirect is followed, at most five times, only into the source or a
   download source, each with its own credential, and a redirect with a
   query only into a source that allows signed queries, as GitHub release
   assets need. A credential therefore never leaves its source.
3. **Pinned locators.** The served index rebuilds every advertised version as
   `sha256/DIGEST/NAME-VERSION.tgz` with the upstream digest. A download must
   name a version and digest in the admitted catalog generation.
4. **Exact bytes.** A cache fill streams the archive into the content store
   with the advertised digest as the expected digest, then inspects it with
   the hosted rules. Chart name, version, apiVersion, type, kubeVersion and
   dependencies must equal the index entry. Different bytes or metadata fail
   the fill (`upstream_integrity_failure` or `upstream_helm_binding_changed`)
   and nothing is cached. The retrieval is completed in the same transaction
   that re-checks the binding.
5. **Policy.** Current digest denials, lifecycle deletion and required review
   apply to the index and downloads. Under review the index lists only
   allowed, cached versions. A failed or negative fill hides that version
   until its retry window ends.
6. **Offline service.** The admitted catalog and cached archives are served
   within the configured fresh and stale windows when the source fails,
   including after a restart. An uncached version is unavailable.
7. **Read-only.** A proxy refuses publication with `405`.
8. **Provenance files.** A pinned locator with `.prov` appended reads the
   upstream provenance file at the bound archive URL with `.prov` appended,
   through the same delivery path and sources. The archive is resolved first,
   under its policy, so the file is served only while the archive is. A fill
   keeps the file (64 KiB at most) only when its clear-signed message names
   the coordinate and the digest the admitted index advertised
   (`upstream_provenance_invalid`, `upstream_provenance_budget` and
   `upstream_helm_binding_changed` otherwise); an upstream `404` is cached as
   a negative answer. The file is cached as its own artifact under the
   ordinary decision path. The signature is the client's to verify.

## Consequences

- Archives hosted on another host, such as GitHub release assets, need that
  host, and any storage it redirects to, as download sources.
- A proxy may be a group member, consulted only for chart names no hosted
  member owns (ADR 0080).
- Linux replay remains planned; replication is ADR 0109.
