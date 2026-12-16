# 0149: Hosted Eclipse p2 repositories

Status: accepted. Local macOS ARM64 evidence with stock Maven 3.10.0 and
Tycho 5.0.4; no Linux replay yet.

## Problem

GOAL lists Eclipse p2 among the additional ecosystems (FMT.P2). Tycho
builds and the p2 director resolve OSGi bundles and features from p2
repositories.

## Decision

1. **Customer-built repository.** A hosted p2 repository serves, at
   `/p2/REPO/`, what a stock build writes (for example Tycho's
   `eclipse-repository` with `xzCompress` false):
   - `artifacts.jar` and `content.jar`;
   - an optional `p2.index`;
   - artifacts under `plugins/`, `features/` and `binary/`.
2. **Checks.**
   - A bundle's manifest, or a feature's `feature.xml`, must name the id
     and version in its path. Artifacts are immutable.
   - `artifacts.jar` is accepted only when every artifact it lists is
     already stored with the listed `download.checksum.sha-256` and
     `download.size`.
   - `content.jar` must hold a p2 metadata repository.
   - `p2.index` may name only `artifacts.xml` and `content.xml`. Clients
     then never read `.xz` copies, which cratectl does not verify.
3. **Access.** Clients authenticate with the cratectl token as the Basic
   password. For Tycho, that is a `settings.xml` server whose id matches the
   repository's.

4. **Groups as composites.** A p2 group serves a generated
   `compositeArtifacts.jar`, `compositeContent.jar` and `p2.index` whose
   children are its members' URLs. Clients read each member directly,
   under that member's own grants, so a group cannot widen access.
   Loading is not atomic, so a member that cannot be read is skipped.

5. **Proxy of simple repositories.** A p2 proxy caches an upstream's
   `artifacts.jar` and `content.jar` after validating them, and serves its
   own `p2.index` naming only those jar indexes. An artifact is admitted
   only with the SHA-256 the verified upstream `artifacts.jar` lists for it.

## Consequences

Tycho builds resolve from governed p2 repositories with replication, search,
lifecycle and grants like other formats. Upstreams published only as composites or with xz-only indexes, as
download.eclipse.org is, are not proxied yet; they need composite rewriting
and xz decoding.
