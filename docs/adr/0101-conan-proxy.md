# 0101: Proxy upstream Conan 2 remotes by revision

Status: accepted. Local macOS ARM64 evidence with stock Conan 2.35.0;
Linux and CI replay pending.

## Problem

GOAL requires Conan proxies (FMT.CONAN.PROXY). An upstream Conan 2 remote
with the revisions capability serves, for each reference:

- `revisions` and `latest`: recipe revisions with their upstream times;
- `revisions/RREV/files` and each file of a recipe revision;
- `revisions/RREV/packages/PKGID/revisions`, `latest`, `files` and each file
  of a package revision.

A revision ID is the MD5 of its manifest's file lines, so it names content,
but MD5 is not collision resistant and the client trusts whatever bytes a
remote returns for that ID. Recipes are Python programs that the client
runs; cratectl must not. A proxy must serve only bytes that verify as the
revision they are listed under, keep serving them when the remote is down,
never let a remote change them later, and apply current policy to every
answer.

## Decision

1. **Endpoint.** A proxy with `format: conan` is served at
   `/conan/REPOSITORY` with the same client authentication as a hosted
   repository (ADR 0089). It answers `v1/ping` itself. Toward the remote it
   sends the configured upstream credential as a bearer token, or nothing.
2. **Catalogs.** The remote's recipe revision list, package revision lists
   and file lists are fetched through the shared fenced retrieval lease and
   cache policy and kept as catalogs under `conan-catalog/`. A revision list
   keeps at most the native version limit of entries, each a canonical
   revision ID with a parseable time, once; any other entry is dropped. A
   file list keeps only the file names a revision may hold and must name the
   manifest. Catalogs are bounded to 8 MiB of upstream JSON.
3. **Revision fill.** A revision is filled as a client uploads one. Every
   listed file except the manifest is fetched and inspected with the hosted
   rules: bounded UTF-8 text, `conaninfo.txt` hashing to its package ID, and
   inert gzip tar archives within member and expansion limits. The manifest
   is fetched last. It must be canonical, hash to the revision being filled
   and verify against the fetched files exactly as on upload. A package
   revision is filled only after its recipe revision. The manifest records
   the SHA-256 of every file it bound, and the completing transaction checks
   that each is still the cached file. Cached revision files then form a
   complete revision with the hosted rules, at the hosted storage paths.
   A manifest of another revision, or files that do not verify, fail the fill
   with `upstream_integrity_failure` (`502`), and nothing of the revision is
   listed.
4. **Pinned files.** Once a manifest is cached, it and every file it bound
   never change. A refresh that returns other bytes fails with
   `upstream_conan_binding_changed` and the cached bytes stay. A file no
   manifest binds yet is not pinned, so a remote that once sent bytes that
   did not verify cannot keep the revision from completing later.
5. **Listings.** `revisions` lists the remote's revisions newest first by
   upstream time. A revision is withdrawn when any of its cached files is
   denied or deleted, or when its fill failed within the retry window.
   Under required review only complete cached revisions whose files are all
   allowed are listed. `latest` fills the newest listed revision and answers
   it; when that fill fails, it tries the next, up to four revisions. Package
   revisions follow the same rules under a complete recipe revision.
6. **Files and search.** File lists and downloads come only from complete
   revisions under current policy, through the shared read path. Package
   search answers from complete cached revisions, as a hosted repository
   does. Reference search adds the remote's own answer for the pattern,
   cached as a catalog under the cache policy, so recipes not cached yet are
   found. Searching fills no revision, and a remote that cannot answer
   leaves the cached recipes.
7. **Offline service.** Catalogs and revision files are served within the
   configured fresh and stale windows when the remote fails, after a restart
   too. An uncached revision is unavailable.
8. **Read-only.** Uploads and `conan remove` answer `405`. A proxy cannot be
   a group member, as for every Conan group (ADR 0099).

## Consequences

- `conan search` through a proxy names the remote's recipes too, while
  `conan list` of revisions and packages shows only what was already cached;
  installing by reference fills on demand.
- A remote that rebuilds a revision's archives with other bytes cannot
  replace cached bytes; the first verified bytes win.
- A proxy carries its remote's metadata and signature files (ADR 0089), at
  most 64 per revision, leaving out any the remote lists but cannot serve.
  Conan 1 remotes are not implemented.
