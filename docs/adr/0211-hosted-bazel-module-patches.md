# 0211: Hosted Bazel module patches

Status: accepted. Local macOS ARM64 evidence with stock Bazel 9.3.3
(bazelisk); Linux replay pending.

## Problem

A Bzlmod registry can patch a module's source. `source.json` names patch
files under `modules/NAME/VERSION/patches/`, each with its integrity, and a
`patch_strip`. Bazel downloads the archive and each patch, checks their
integrity and applies the patches in order. The Bazel Central Registry
patches many modules this way, and a Bazel proxy already carries a remote's
patches (ADR 0114). A hosted registry served no patches (ADR 0112), so a
team could not host a third-party module with its fixes.

Changing a published version's patches would change the source of a version
that builds and lockfiles already resolved.

## Decision

1. **Upload before the archive.** A writer uploads each patch with
   `PUT modules/NAME/VERSION/patches/FILE`, before the version's archive.
   - A patch is a unified diff of at most 1 MiB of UTF-8 text without NUL
     bytes.
   - It has at least one file and one hunk, and each hunk is exactly as long
     as its header says.
   - It touches no `MODULE.bazel`. The registry serves the archive's own,
     which resolution used.
   - File names follow `source.json`'s rule, and a version holds at most 64
     patches.
   - The same bytes are accepted again; other bytes conflict.
2. **The archive seals them.** Publishing the version's archive, with
   `?patch_strip=N` (0–16, default 0), records every patch uploaded for the
   version, with its `sha256-` integrity and the strip, in the archive's
   record, in the same journal mutation.
   - After that, a new patch for the version is refused (409); publish a
     new version instead.
   - `patch_strip` without patches is refused.
3. **Serving.** `source.json` names the sealed patches and `patch_strip`.
   Bazel applies the patches in name order, the order `source.json` lists
   them, so names such as `0001-…` order them.
   - Patch reads, and `source.json` itself, are served only while every
     sealed patch is available under current decisions, review and
     lifecycle, with the sealed bytes.
   - A denied, deleted or unreviewed patch therefore withholds the
     version's source, and builds that need it fail closed. `metadata.json`
     still lists the version, as for yanking.
4. **Everywhere a version goes.**
   - Groups serve patches from the member that owns the module.
   - Replicas copy patches as entries, checked as uploads are, and keep an
     archive's sealed patches. A replica serves the version only once it
     holds each patch with the sealed bytes.
   - Releases carry an archive's sealed patches as companions with those
     bytes (ADR 0172).
   - Lifecycle operations apply to patches as to archives.

## Consequences

- Hosted registries can carry Bazel Central Registry-style patches, and
  stock Bazel applies them.
- Overlays are not hosted yet. Retention units remain the archives: the
  patches of a retired version stay stored but are never served without
  their archive.
- Evidence:
  - `TestBazelHostedPatchesWithStockBazel` builds through hosted, group and
    replica repositories and covers the refusals and denials.
  - Against the parent commit, a patch upload was refused (405).
