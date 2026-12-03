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
`Chart.yaml` name and strict SemVer version must match the file name. A
coordinate is immutable: the same bytes are accepted again and different
bytes return `409`. Uploads are limited to 32 MiB compressed and 128 MiB
expanded. cratectl reads `Chart.yaml` without rendering templates or opening
nested charts. Provenance (`.prov`) files are not accepted.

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

## Limits

Hosted mode only: proxy and group creation is refused. Search uses
`helm search repo` over the index or the management listing API. There is no
replication, ChartMuseum API or `helm push` plugin endpoint.
