# 0112: Serve hosted Bazel module registries

Status: accepted. Local macOS ARM64 evidence with stock Bazel 9.3.3; no
Linux replay yet.

## Problem

GOAL requires Bazel module repositories (FMT.BAZEL). Bazel's module system
(Bzlmod) reads a registry over HTTP: `bazel_registry.json`,
`modules/NAME/metadata.json` listing versions, and per version
`modules/NAME/VERSION/MODULE.bazel` and `source.json`, which names the source
archive's URL, its `integrity` and a `strip_prefix`. Bazel then downloads and
checks the archive. There is no publish command; registries are files.

A registry's `MODULE.bazel` must be the archive's own, or Bazel resolves a
dependency graph that the downloaded source does not declare. `source.json`
must name bytes cratectl verified, never a URL elsewhere.

## Decision

1. **Repository.** A hosted repository with `format: bazel` serves a registry
   at `/bazel/REPOSITORY/`. Clients pass `--registry=` that URL, before any
   public registry for modules it does not hold, and authenticate with a
   Bazel credential helper.
2. **Publication.** A writer uploads a version's source archive with `PUT
   archives/NAME/VERSION/NAME-VERSION.tar.gz`. Names follow the Bazel Central
   Registry's rule; versions are at most 64 characters of letters, digits and
   `.+-`. The archive is a bounded gzip tar whose entries all lie under one
   top-level directory with a regular `MODULE.bazel`. The `module()` call's
   `name` and `version` string literals must equal the coordinate. Only the
   archive is stored, with the `MODULE.bazel` bytes and the strip prefix in
   its metadata. A version is immutable: republishing answers `409`.
3. **Reads.** `metadata.json` lists the versions whose archives are
   consumable under current decisions, review and lifecycle. `MODULE.bazel`
   and `source.json` are answered from the archive's metadata only while that
   archive is consumable. `source.json` names this repository's archive URL,
   `sha256-` integrity of the stored bytes and the strip prefix; it carries no
   patches or overlays. The archive is served through the shared read path.
4. **Execution.** cratectl never evaluates Starlark or runs anything in an
   archive; it reads `MODULE.bazel` as bytes and two string literals.

## Consequences

- Replicas (ADR 0109) re-inspect each archive and derive its metadata.
- Groups follow ADR 0113 and proxies ADR 0114.
- A version is yanked by the `bazel.yanked` artifact property on its source
  archive. The property is set through the journaled properties API, and its
  value is the reason. `metadata.json` lists each listed version that
  carries it under `yanked_versions`, and a group takes them from the
  module's owner. Stock Bazel then refuses the version unless
  `--allow_yanked_versions` allows it.
- Hosted patches are ADR 0211; hosted overlays are not implemented yet.
- Bazel's own module dependencies still come from another registry.
