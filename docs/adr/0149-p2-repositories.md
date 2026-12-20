# 0149: Hosted Eclipse p2 repositories

Status: accepted. Local macOS ARM64 evidence with stock Maven 3.10.0 and
Tycho 5.0.4, including Eclipse's public update site; no Linux replay yet.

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
   ADR 0208 names each hosted member through the group's view of it, which
   leaves out the ids an earlier member owns.

5. **Proxies.** A p2 proxy serves the upstream's root and each composite
   child below it as a location, at the same relative path:
   - **Shape.** A location's cached upstream `p2.index` says whether it
     is composite or simple, and whether its indexes are jars or `.xz`.
     A location without one is simple with jars, as p2 assumes. The proxy
     serves its own `p2.index` for that shape.
   - **Composites.** `compositeContent.jar` and `compositeArtifacts.jar`
     are validated and served with only the children that resolve inside
     the repository, at most six levels deep, and with non-atomic loading.
     Absolute child URLs, and children that leave the repository or point
     back to an enclosing location, are not proxied. For example,
     SimRel's `../../technology/...` child is dropped.
   - **Indexes.** `content.jar` or `content.xml.xz` is validated and
     served unchanged. xz is decoded within 64 MiB of output, and the
     decoder's dictionary grows only with that output.
   - **Governed artifact index.** The artifact index (`artifacts.jar` or
     `artifacts.xml.xz`) is validated, then served as an `artifacts.jar`
     cratectl writes, with `p2.mirrorsURL`, `p2.mirrorsBaseURL` and
     `p2.statsURI` renamed. Without the rename, p2 clients would download
     from Eclipse's mirrors around cratectl's policy. An index in which
     such a property cannot be renamed is refused.
   - **Artifacts.** An artifact is admitted only with the SHA-256 its
     location's verified artifact index lists. The binding uses indexes
     already cached and reads them again only when they do not list the
     artifact. Released p2 repositories never change an artifact's bytes,
     and download.eclipse.org sends no usable freshness
     (`max-age=8m`), so revalidating both indexes for every download
     stalled Tycho.
   - **Groups.** A group may name proxy members. Its composite lists each
     member's URL like any other.

## Consequences

Tycho builds resolve from governed p2 repositories with replication, search,
lifecycle and grants like other formats.

Stock Tycho 5.0.4 resolved and compiled a bundle against
`org.eclipse.equinox.common` from Eclipse's public 4.38 update site
(`https://download.eclipse.org/eclipse/updates/4.38/`, a composite with one
xz child) through a proxy and through a group of that proxy. The six bundles
it needed were cached, and a denial stopped the build until it was lifted.

Repository references in content metadata are served unchanged. Clients
that follow them reach those repositories directly. Upstream index files
larger than 64 MiB (such as SimRel's content) are refused.
