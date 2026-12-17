# 0115: Serve hosted Puppet module repositories through the Forge v3 API

Status: accepted. Local macOS ARM64 evidence with stock OpenVox 9.5.0
`puppet module install`; no Linux replay yet.

## Problem

GOAL requires Puppet module repositories (FMT.PUPPET). `puppet module
install` (Puppet and its community continuation OpenVox) reads a Forge's v3
API: `GET /v3/releases?module=OWNER-NAME` returns each release's
`metadata.json` document, a `file_uri` relative to the Forge and the file's
SHA-256, and the tool resolves `dependencies` the same way before
downloading. A release archive is a gzip tar holding `metadata.json`.

## Decision

1. **Repository.** A hosted repository with `format: puppet` serves the
   Forge subset at `/puppet/REPOSITORY`. Clients pass
   `--module_repository` that URL and send a token with
   `forge_authorization` set to `Bearer TOKEN`.
2. **Publication.** A writer uploads a release with
   `PUT v3/files/OWNER-NAME-VERSION.tar.gz`. The archive must be a bounded
   gzip tar whose entries lie under one top-level directory holding a regular
   `metadata.json` whose `name` (`OWNER-NAME` or `OWNER/NAME`) and SemVer
   `version` match the file name, with bounded `dependencies` of names and
   version requirements. Only the archive is stored, with the metadata
   document and the MD5 the Forge reports. Releases are immutable.

   The Forge API's own publication, `POST v3/releases` with the archive as
   the multipart/form-data field `file`, is accepted too. The module and
   version then come from `metadata.json`, the archive is checked the same
   way, and the answer is `201` with the release's `uri`, `slug` and
   `file_uri`. Publishing an existing version answers `409`, as the Forge
   does. Groups and proxies refuse it.
3. **Reads.** `v3/releases?module=OWNER-NAME` lists consumable releases
   under current decisions, review and lifecycle, oldest first, with
   `metadata`, `file_uri`, `file_sha256` and `file_md5`; a module without
   one answers `404`. `v3/files/...` serves the archive through the shared
   read path. Search is offered through the management API.
4. **Execution.** cratectl never runs anything in a module; it reads
   `metadata.json` as JSON.

## Consequences

- Replicas (ADR 0109) re-inspect each release and recompute its metadata and
  MD5; groups follow ADR 0116.
- Proxies follow ADR 0117. The Forge's search endpoints are not implemented;
  search is offered through the management API.
- Publication was exercised with stock curl in the Forge API's documented
  form; PDK and puppet-blacksmith were not run.
