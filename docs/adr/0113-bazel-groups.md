# 0113: Serve ordered Bazel registry groups by module ownership

Status: accepted. Local macOS ARM64 evidence with stock Bazel 9.3.3; no Linux
replay yet.

## Problem

GOAL requires Bazel groups (FMT.BAZEL.GROUP). A group gives Bazel one
`--registry` over several hosted registries. Bazel resolves a module's
versions from one `metadata.json`; mixing one module's versions from several
members would let a lower member add or replace versions another team owns.

## Decision

1. **Members.** A group's members are 1–32 hosted Bazel registries, read in
   order, each with the requester's own grant.
2. **Ownership.** A module name belongs to its explicit namespace owner
   (`archives/NAME/`), or else to the first member holding any archive of it,
   whatever its state, so a denied or deleted version never falls through to
   a lower member.
3. **Reads.** `metadata.json`, `MODULE.bazel` and `source.json` come from the
   owner under the group's and the owner's review. `source.json` names the
   group's archive URL, and archives are served from the owner through the
   shared read path with the group recorded.
4. **Read-only.** Publication to a group answers `405`.
