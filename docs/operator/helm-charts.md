# Helm HTTP chart repositories

Create a repository with `format: helm-http` and `mode: hosted`. Its root is
`/helm/REPOSITORY/`. Give publishers write access and consumers read access.
A repository that requires review lists and serves only approved exact
digests. Charts stored in an OCI repository use the OCI endpoint instead
([OCI](oci.md)).

## Publish a packaged chart

Package the chart with stock Helm, then upload the archive to its exact
coordinate. Keep the writer token in a private curl configuration.

```sh
helm package ./CHART
curl --config /private/path/writer.curl.conf --cacert /private/path/ca.crt \
  --upload-file CHART-VERSION.tgz \
  https://registry.example/helm/REPOSITORY/charts/CHART-VERSION.tgz
```

A successful upload returns `201` and the digest in `X-Checksum-Sha256`.
The archive must have one root directory named for the chart. Its
`Chart.yaml` name and strict SemVer version, optionally with the leading
`v` stock Helm accepts (`cert-manager-v1.19.6.tgz`), must match the file
name. Other loose versions such as `1.2` are refused. A
coordinate is immutable: the same bytes are accepted again and different
bytes return `409`. Uploads are limited to 32 MiB compressed and 128 MiB
expanded. cratectl reads `Chart.yaml` without rendering templates or opening
nested charts.

## ChartMuseum clients

A hosted repository also accepts ChartMuseum's upload API, so the stock
`helm cm-push` plugin (chartmuseum/helm-push 0.11.1) and ChartMuseum curl
recipes publish directly. Every Helm index advertises the repository's API
root in `serverInfo.contextPath` (`/helm/REPOSITORY`, after any path in the
public URL), where the plugin finds it:

```sh
helm repo add cratectl https://registry.example/helm/REPOSITORY \
  --ca-file /private/path/ca.crt --username token --password-stdin < /private/path/writer.token
helm cm-push ./CHART cratectl
curl --config /private/path/writer.curl.conf --cacert /private/path/ca.crt \
  --data-binary @CHART-VERSION.tgz https://registry.example/helm/REPOSITORY/api/charts
```

`POST api/charts` takes the archive as the body or as a multipart form's
`chart` field, with an optional `prov` field; `POST api/prov` takes a
provenance file. Each is published at the coordinate its `Chart.yaml` or
signed message declares, under the same checks, immutability and
authorization as `PUT`, and answers `201 {"saved":true}`. `?force` does not
replace a published coordinate. Groups and proxies refuse uploads with `405`.
ChartMuseum's listing and delete API is not offered: use the index, search
and the lifecycle API.

## Provenance files

A chart signed with `helm package --sign` has a provenance file beside its
archive. Upload the archive first, then the provenance file to the archive's
path with `.prov` appended:

```sh
helm package --sign --key 'Publisher' --keyring /private/path/secring.gpg ./CHART
curl --config /private/path/writer.curl.conf --cacert /private/path/ca.crt \
  --upload-file CHART-VERSION.tgz.prov \
  https://registry.example/helm/REPOSITORY/charts/CHART-VERSION.tgz.prov
```

cratectl reads the clear-signed message and accepts it only when it names
this chart and version and the SHA-256 digest of the archive already
published at that coordinate. It refuses a file for an unpublished archive
(`409 helm_chart_missing`), for other bytes at that coordinate
(`409 helm_provenance_mismatch`) and a malformed or misplaced file
(`400 invalid_helm_provenance`). Files are limited to 64 KiB and immutable
like archives. cratectl does not verify the OpenPGP signature or hold any
key: consumers verify it against the publisher's public keyring.

```sh
helm pull cratectl/CHART --version VERSION --verify --keyring /private/path/publisher.gpg
```

Stock Helm fetches the provenance file at the archive URL with `.prov`
appended, from a hosted repository, a group (whose pinned locators serve the
owner's file for the advertised digest), a pull replica, which copies the
files with their archives, or a proxy, which fetches the upstream file beside
the archive and keeps it only when it names the digest the upstream index
advertised. A file is served only while its archive is: a denied or deleted
archive withholds it. Deny a provenance file's own digest to withhold just
the file; `--verify` then fails while plain pulls continue. Retention removes
archives but leaves their files.

## Consume with stock Helm

```sh
helm repo add cratectl https://registry.example/helm/REPOSITORY \
  --ca-file /private/path/ca.crt --username token --password-stdin < /private/path/reader.token
helm repo update cratectl
helm search repo cratectl/ --versions
helm pull cratectl/CHART --version VERSION
```

A chart that depends on another chart in this repository names the same URL
in `dependencies[].repository`. `helm dependency update` then uses the added
repository's credential.

`index.yaml` is rebuilt from current state on every read. It lists each
chart's versions newest first, with the exact SHA-256 digest and a relative
archive URL. Denied digests, deleted releases and, under required review,
unapproved digests are omitted, and their direct downloads are refused.

## Review, delete and restore

Allow or deny an exact digest from the console Packages view or with
`PUT /api/v1/repositories/REPOSITORY/decisions`. Delete and restore a release
with `PUT /api/v1/repositories/REPOSITORY/artifacts/lifecycle`
([Native lifecycle](native-lifecycle.md)). A deleted coordinate cannot be
republished until it is restored.

## Group chart repositories

A group (`mode: group`) serves one `index.yaml` over ordered members of
format `helm-http`. The first hosted member that holds any version of a chart name
owns that name: the group lists only the owner's current, permitted versions
and never fills gaps from a lower member. A denied or deleted release in the
owner keeps the name owned. Set `namespace_owners` (for example
`{"web/": "platform-charts"}`) to assign a chart name to a specific member.

```json
{"name": "all-charts", "format": "helm-http", "mode": "group",
 "settings": {"members": ["team-charts", "platform-charts"]}}
```

Group index entries point to `sha256/DIGEST/CHART-VERSION.tgz`. A download is
served only when the current owner still holds exactly that digest; otherwise
it returns `409` and the client should refresh the index. Groups are
read-only: publish to a hosted member. Readers need read access to the group
and to every member it consults, so a group never widens access to a
restricted member. Add the group with `helm repo add` like any repository.

Members may also be proxies. A proxy member serves only chart names that no
hosted member holds, whatever the order, so a public repository cannot
shadow a private chart; a name pinned to a hosted member with
`namespace_owners` never comes from a proxy. The group's index lists the
proxy's versions of such names, and under review only those allowed in the
proxy.

## Proxy an upstream chart repository

A proxy (`mode: proxy`) reads an upstream `index.yaml` and serves its
versions read-only. Configure the source, its permitted networks and a
credential reference like other proxies:

```json
{"name": "stable-mirror", "format": "helm-http", "mode": "proxy",
 "settings": {"upstream": {"url": "https://charts.example.test/stable/",
   "networks": ["203.0.113.0/24"], "credential_ref": "stable-charts"},
  "cache": {"fresh_seconds": 300, "stale_seconds": 3600, "negative_seconds": 60}}}
```

The proxy advertises a version only when the upstream entry has a sha256
`digest` and its archive URL resolves inside the configured source URL or a
configured download source. For charts published as GitHub release assets,
add the release download path and the storage it redirects to, which signs
its URLs:

```json
"download_sources": [
  {"url": "https://github.com/OWNER/REPO/releases/download/", "networks": ["0.0.0.0/0", "::/0"]},
  {"url": "https://release-assets.githubusercontent.com/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}]
```

Versions whose archives live anywhere else are not listed, and redirects are
followed only into these sources, each with its own credential. Every served URL is `sha256/DIGEST/CHART-VERSION.tgz`; the proxy
fetches the archive on first download, checks the digest and Chart.yaml
against the index and caches the exact bytes. Changed origin bytes fail with
`502` and are not cached. Denials, deletion and review apply to proxied
digests. When the source is down the admitted index and cached archives are
served within the cache windows. An index or archive that is never fresh,
because the fresh window is zero or the source answers `max-age=0`, is
revalidated on every read and still served stale while the source fails;
`no-cache` or `must-revalidate` from the source rules out stale use. Add the
proxy with `helm repo add` like any repository; it refuses publication.

Hosted Helm replicas can pull the charts and provenance files a proxy has
cached, never its catalog (ADR 0197; see [replication](replication.md)).

## Limits

Proxies take archives only from the configured source. Search uses
`helm search repo` over the index or the management listing API. There is no
`helm push` endpoint for OCI-style chart uploads to these repositories; use an
OCI repository for those. Replication is ADR 0109 for hosted repositories and
ADR 0197 for proxies.
