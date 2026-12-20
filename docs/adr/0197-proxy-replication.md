# 0197: Replicate the files a catalog-bound proxy cached

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
Helm and GnuPG, stock dart, stock ansible-galaxy and stock SwiftPM; no
native Linux replay yet.

## Problem

ADR 0109 replicates hosted repositories only. A site that proxies a public
registry through cratectl often wants its edge sites to receive what it
admitted without each edge reaching the internet, and the Helm, Pub, Ansible
and Swift proxy capabilities ask for replication. These proxies bind each
download to an admitted catalog and store each file they fetched at its
digest-pinned path, `sha256/DIGEST/FILE` (ADRs 0081, 0093, 0095), which no
hosted repository serves, beside an upstream catalog that only the proxy can
interpret.

## Decision

1. **Feed.** A Helm, Pub, Ansible or Swift proxy serves the replication feed of
   ADR 0109. It lists the files the proxy has cached, each at the path a
   hosted repository of its format serves it: Helm charts and provenance
   files at `charts/NAME-VERSION.tgz` and `.tgz.prov`, Pub archives at
   `packages/NAME/versions/VERSION.tar.gz` and Ansible collections at
   `collections/NAMESPACE-NAME-VERSION.tar.gz`. Each was checked by the
   hosted rules for that path when the proxy stored it. When the proxy
   stored more than one copy under one file name, as after the upstream
   changed a version's digest, the entry is the newest. A Swift proxy
   already keeps each release archive, with its signature, at its hosted
   path, `packages/SCOPE/NAME/VERSION.zip`, beside catalogs that are never
   listed. The upstream catalog and anything not cached are never listed,
   so a replica receives only what clients fetched through the proxy.
   Current digest decisions, required review and lifecycle deletion
   withdraw entries as they do for hosted feeds.
2. **Content.** `replication/content?path=` maps the hosted path to the
   newest stored copy and serves its bytes under the proxy's current policy
   and cache state, as a native read would. It never contacts the upstream.
3. **Replica.** The replica is an ordinary hosted replica of the format:
   it checks each file by the hosted rules, a Helm provenance file only
   beside the archive whose digest it binds, and builds its own index. A
   replica of a proxy is pull-only, since push replication requires a
   hosted source. Upstream catalog state that no cached file carries, such
   as a Pub version's retraction or an upstream publication time, does not
   reach it: a replica dates each file by when the proxy cached it.

## Consequences

A Conan proxy, like a Swift proxy, keeps each recipe and package file at
its hosted path beside catalogs that are never listed. Its feed lists those
files in path order, which puts each revision's manifest after the files it
names, as a hosted Conan feed does; a Conan replica checks them by the
hosted rules.

A RubyGems proxy keeps each archive at a pinned locator one directory
deeper than the others, sha256/DIGEST/NAME/FULL_NAME.gem; its feed lists
each at `gems/FULL_NAME.gem`, where a hosted repository serves it, and a
RubyGems replica checks it by the hosted rules. Its versions index and
per-gem catalogs are never listed.

A Git LFS proxy keeps each object at its hosted path,
`objects/OID[0:2]/OID[2:4]/OID`, as a hosted repository does, so its feed
lists those paths and a Git LFS replica checks each object by its digest.

Edge sites serve exactly the charts, packages and collections their hub
admitted, with the hub's bytes: stock `helm pull --verify` succeeds against
a replica with the publisher's keyring, stock SwiftPM verifies a replicated
release's signature against the publisher's root, and stock dart and
ansible-galaxy resolve and install from replicas, as stock Conan does from
a Conan replica, stock gem from a RubyGems replica and stock git-lfs from a
Git LFS replica. Files no client fetched at the hub stay absent until one
does. Other proxy formats are not
replication sources yet.
