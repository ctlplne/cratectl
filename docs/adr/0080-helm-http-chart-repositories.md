# 0080: Serve hosted Helm HTTP chart repositories

Status: accepted. Hosted and group modes. Local macOS ARM64 evidence; no
Linux or CI replay yet.

## Problem

GOAL requires Helm HTTP chart repositories (FMT.HELM-HTTP): `index.yaml` plus
packaged chart archives, consumed by stock `helm repo add`, `helm search repo`,
`helm pull` and `helm dependency update`. OCI charts already use the OCI
registry. The classic protocol has no publish operation of its own; Nexus and
Artifactory accept an HTTP upload of the packaged archive.

## Decision

1. **Format and endpoint.** Repositories use `format: helm-http` and are served
   at `/helm/REPOSITORY/`. Hosted and group modes are described here; proxy
   mode is ADR 0081.
2. **Immutable coordinates.** A writer publishes a `helm package` archive with
   `PUT /helm/REPOSITORY/charts/NAME-VERSION.tgz`. The bytes are staged and
   synced before the reference commits. One coordinate holds one digest; the
   same bytes are idempotent and different bytes conflict. A deleted
   coordinate cannot be republished until it is restored.
3. **Bounded, inert inspection.** `internal/helmchart` reads one gzip tar with
   a single root directory named for the chart. It refuses links, devices,
   sparse members, duplicate or escaping names, file parents and trailing
   data. Archives are limited to 32 MiB compressed, 128 MiB expanded and 10,000
   members; `Chart.yaml` is limited to 256 KiB. Templates are never rendered,
   values never evaluated, hooks never run and nested chart archives never
   opened.
4. **Chart.yaml parsing.** `go.yaml.in/yaml/v3` v3.0.4 (MIT and Apache-2.0,
   notice in `third_party/licenses`) decodes one document. Anchors, aliases,
   merge keys and extra documents are refused before decoding. The name must
   match the file name and the version must be strict SemVer 2, optionally
   with the leading `v` stock Helm accepts and widely used public charts
   carry (cert-manager's `v1.19.6`); it orders as the same SemVer version.
   Other loose forms (`1.2`, `v1`) are refused. Every field
   the index carries (dependencies, maintainers, keywords, sources, links,
   annotations) has a count and length bound; links must be HTTP(S) without
   embedded credentials.
5. **Index projection.** `index.yaml` is rebuilt from current references in one
   read transaction. It omits denied digests, deleted references and, under
   required review, unapproved digests. The body is JSON, which is valid YAML
   and is parsed by stock Helm. Versions are ordered newest SemVer first.
   `generated` is the newest included publication time, so an unchanged
   archive set gives identical bytes and ETag. The index is bounded by the
   native version and metadata budgets and fails closed when either is
   exceeded.
6. **Authorization.** Reads use the tenant credential as a bearer token or a
   Basic password (`helm repo add --username token --password-stdin`).
   Downloads go through the shared resolution path, so decisions, lifecycle
   state and repository grants apply as they do for other formats.

7. **Groups.** A group's members are hosted Helm HTTP repositories or Helm
   HTTP proxies (ADR 0081), read in order with the requester's own grant for
   each. Each chart name belongs to its explicit namespace owner or else the
   first hosted member holding any version of it; a denied or deleted release
   in the owner keeps the name owned, so a lower member never substitutes
   different bytes. Index entries use `sha256/DIGEST/NAME-VERSION.tgz`, and a
   download is served only when the current owner holds exactly that digest
   under current policy.
8. **Proxy members.** A proxy member answers for a chart name only when no
   hosted member owns it and its namespace owner, if any, is that proxy, so a
   remote never shadows a private chart whatever the member order. The
   group's index adds the pinned entries the first proxy member listing such
   a name offers, under its own policy and, for a reviewed group, only those
   allowed in the proxy. A pinned locator of such a name is served by the
   proxy whose admitted index binds it, under the group's policy as well as
   the proxy's.

9. **Provenance files.** A hosted repository stores a chart's provenance file
   (`helm package --sign`) at `charts/NAME-VERSION.tgz.prov`, as its own
   immutable artifact with Helm's provenance media type
   (`application/vnd.cncf.helm.chart.provenance.v1.prov`) under the ordinary
   decision and lifecycle path. Publication parses the clear-signed message
   (64 KiB at most: hash headers, dash-escaped Chart.yaml metadata, the YAML
   document end marker, exactly one `files` digest, an armored signature) and
   requires it to name this coordinate and the digest of the archive already
   published there; the bound digest is kept as the artifact's metadata. A
   read serves the file only while the archive is consumable and still has
   that digest, and a group serves the owner's file at its pinned locator with
   `.prov` appended under the same binding. cratectl checks the binding, not
   the OpenPGP signature: it holds no keys, and the consuming client verifies
   the signature against the publisher's keyring (`helm pull --verify`).

10. **ChartMuseum uploads.** A hosted repository accepts ChartMuseum's upload
   API beneath `/helm/REPOSITORY`: `POST api/charts` with the archive as the
   body or a multipart `chart` field (and optional `prov` field), and
   `POST api/prov`. An upload names no coordinate, so cratectl reads the
   name and version from the archive's root `Chart.yaml` (which must name
   that directory) or from the provenance file's signed message, then
   publishes exactly as `PUT` does at that coordinate. A form has at most two
   parts, each bounded as its `PUT` is; the provenance file is published after
   the archive whatever the form order. Every index carries
   `serverInfo.contextPath`, where the stock `helm cm-push` plugin finds the
   upload path; Helm ignores the field. `?force` never replaces bytes, and
   groups and proxies answer `405`.

## Consequences

- ChartMuseum's listing and delete API is not offered; publication uses
  `PUT`, curl or `helm cm-push`.
- Proxies fetch upstream provenance files beside archives (ADR 0081), and a
  group serves a proxy member's file at the same pinned locator. Retention
  removes archives but leaves their provenance files, which are then never
  served. Server-side signature policy for charts (a trusted keyring) remains
  planned.
- A chart file name that splits into two valid name/version pairs resolves to
  the first; publication then fails unless Chart.yaml names that pair.
- Proxies are ADR 0081. Search beyond the index and replication remain
  planned.
