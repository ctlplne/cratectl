# 0197: Replicate a Helm proxy's cached charts

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Helm and GnuPG; no native Linux replay yet.

## Problem

ADR 0109 replicates hosted repositories only. A site that proxies a public
chart repository through cratectl often wants its edge sites to receive the
charts it admitted without each edge reaching the internet, and the Helm
proxy capability asks for replication. A proxy stores each chart it fetched
at its digest-pinned path, `sha256/DIGEST/NAME-VERSION.tgz` (ADR 0081),
which no hosted repository serves, beside an upstream catalog that only the
proxy can interpret.

## Decision

1. **Feed.** A Helm proxy serves the replication feed of ADR 0109. It
   lists the archives and provenance files the proxy has cached, each at
   the path a hosted repository serves it, `charts/NAME-VERSION.tgz` and
   `.tgz.prov`. When the proxy stored more than one copy under one file
   name, as after the upstream changed a version's digest, the entry is the
   newest. The upstream catalog and anything not cached are never listed,
   so a replica receives only what clients fetched through the proxy.
   Current digest decisions, required review and lifecycle deletion
   withdraw entries as they do for hosted feeds.
2. **Content.** `replication/content?path=` maps the hosted path to the
   newest stored copy and serves its bytes under the proxy's current policy
   and cache state, as a native read would. It never contacts the upstream.
3. **Replica.** The replica is an ordinary hosted Helm replica: it checks
   each archive and provenance file by the hosted rules, a provenance file
   only beside the archive whose digest it binds, and builds its own index.
   A replica of a proxy is pull-only, since push replication requires a
   hosted source.

## Consequences

Edge sites serve exactly the charts their hub admitted, with the hub's
bytes, and stock `helm pull --verify` succeeds against a replica with the
publisher's keyring. Charts no client fetched at the hub stay absent until
one does. Other proxy formats are not replication sources yet.
