# 0151: Bower repositories over git's dumb HTTP protocol

Status: accepted. Local macOS ARM64 evidence with stock bower 1.8.14 and
stock git; no Linux replay yet.

## Problem

GOAL lists Bower among the additional ecosystems (FMT.BOWER). Stock bower
looks a package up in a registry, which returns a git URL. It then lists
that repository's tags and clones the tag matching the requested version.
Nexus's current databases no longer support Bower, and Artifactory needs a
bower resolver plugin.

## Decision

1. **Publication.** A writer publishes `NAME/VERSION.tar.gz` (strict
   SemVer) to `/bower/REPO/`. Its `bower.json`, at the root or under one
   top-level directory, must name the package. Links and escaping paths are
   refused. Versions are immutable.
2. **Git objects.** For each version cratectl writes the loose objects of
   one deterministic commit: the package's files as blobs and trees, with a
   fixed author and time. They are stored content-addressed at
   `NAME.git/objects/xx/…`. The SHA-1 is git's object name, computed in
   `internal/crypto`. Integrity rests on the stored SHA-256 like any
   artifact, and each object is re-checked against its name whenever it is
   received from elsewhere.
3. **Serving.**
   - `packages/NAME` returns `{name, url}` with the repository's URL.
   - `NAME.git/info/refs` is served as git's dumb-protocol list:
     `refs/tags/vVERSION` for each consumable version (one that is not
     retired, denied or unreviewed), and `refs/heads/main` at the newest.
   - `NAME.git/HEAD`, an empty `objects/info/packs` and the loose objects
     complete the repository.
4. **Access.** bower sends the token in the registry URL's userinfo; git
   reads it from `.netrc` as the password.
5. **Group.** A package resolves from the first member holding it, under
   that member's grants. The lookup's URL stays on the group.
6. **Proxy.** It proxies an upstream registry whose packages are dumb-HTTP
   git repositories at `UPSTREAM/NAME.git`, such as another cratectl. The
   lookup is accepted only if it names exactly that repository, and is
   rewritten to the proxy. References are cached under the cache policy.
   Each loose object is admitted only if its content matches its SHA-1 name.

## Consequences

Stock bower installs governed packages with version ranges, lifecycle,
grants, search and replication. Upstreams that serve git only over the
smart protocol, such as GitHub, cannot be proxied. bower's public registry
points at such repositories.
