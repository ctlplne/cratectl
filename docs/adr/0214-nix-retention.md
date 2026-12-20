# 0214: Retention for Nix store paths

Status: accepted. Local macOS ARM64 evidence with stock Nix 2.32.4 in a
Linux container; Linux replay pending.

## Problem

ADR 0204 left Nix out of retention units. A store path's closure names
exact paths, so retiring an older path could break a kept path that
references it, and narinfo references were not recorded. A Nix cache could
therefore only grow.

## Decision

1. **Record references.** A hosted or replicated narinfo records its
   `References` (store path base names), as the narinfo names them, in its
   metadata. Narinfos stored before carry none.
2. **Units.** A store path is a version of the package its name gives, split
   as Nix's `parseDrvName` splits it, at the first dash a digit follows:
   `cratectl-app-1.0` is `cratectl-app` 1.0, `glibc-2.38-27-bin` is `glibc`
   2.38-27-bin. A name without a version is a package with one version per
   path. Versions rank by first publication, as for every format (ADR 0155).
   A path is retired by its narinfo, and its NAR stays stored, as an OCI
   manifest's blobs do.
3. **Closures.** A path is `referenced`, and not retired, while another live
   narinfo in the cache references it. It is held the same way while any
   live narinfo records no references, since what that narinfo needs is
   unknown. The plan applies this rule, and so does each retirement, again,
   at the time it happens. A path that only an older path needs is
   therefore retired by a later run, after that older path.

## Consequences

- A kept path's closure always substitutes. Retention only ever removes
  paths that no live path needs.
- A cache holding narinfos stored before references were recorded retires
  nothing until those are deleted.
- Retired paths' NARs are not reclaimed by retention.
- Evidence: `TestNixRetentionKeepsClosuresWithStockNix`. Against the parent
  commit, a Nix retention policy was refused (400).
