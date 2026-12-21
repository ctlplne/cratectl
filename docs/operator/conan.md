# Conan repositories

A hosted repository with `format: conan` serves Conan recipes and binaries
to the stock `conan` client at `/conan/REPOSITORY`. Conan 2 and Conan 1.x
with revisions enabled both work.

```json
{"name": "cpp", "format": "conan", "mode": "hosted", "require_review": false}
```

## Configure the client

```bash
conan remote add cpp https://cratectl.example.test/conan/cpp
export CONAN_LOGIN_USERNAME_CPP=cratectl CONAN_PASSWORD_CPP="$CRATECTL_TOKEN"
```

Conan sends the token when the server first asks for credentials and keeps
it as its bearer token. The username is not checked. Keep the token in
private configuration.

### Conan 1

Enable revisions and log in once per remote:

```bash
export CONAN_REVISIONS_ENABLED=1
conan remote add cpp https://cratectl.example.test/conan/cpp
conan user cratectl -r cpp -p "$CRATECTL_TOKEN"
conan create . demo/stable
conan upload 'words/1.0@demo/stable' -r cpp --all --confirm
```

cratectl recomputes Conan 1 package IDs from `conaninfo.txt`, so a binary
cannot be stored under another package's ID. Packages that use
`python_requires` cannot be checked that way and are refused.

## Publish

Use a writer token:

```bash
conan create .
conan upload 'words/1.0' -r cpp --confirm
```

## Install, list and search

Use a reader token:

```bash
conan install --requires=words/1.0 -r cpp
conan list 'words/1.0:*' -r cpp
conan search 'wor*' -r cpp
```

## Behaviour

- cratectl never runs recipes. It checks each manifest against the stored
  files: the revision must be the manifest's hash, the archives must hold
  exactly the listed files, and `conaninfo.txt` must hash to its package ID.
- A revision is visible only when its manifest and every file it lists are
  stored and consumable. Interrupted uploads stay invisible; upload again.
- Files never change. Uploading identical bytes again succeeds. Different
  bytes for an existing revision file are refused (409).
- A writer's `conan remove` withdraws the files it names through the
  artifact lifecycle. It can name a reference, a recipe revision, a
  revision's packages, one package or one package revision. Each file is
  soft-deleted, journaled with the reason `native conan remove`, and
  restorable within retention, and a held file refuses the removal (409). A
  removed revision is not republished until it is restored. Readers are
  refused (403).
- Approve, deny, delete and restore files with the decision and lifecycle
  APIs. Paths look like `conan/words/1.0/_/_/RREV/export/conanfile.py` and
  `conan/words/1.0/_/_/RREV/package/PKGID/PREV/conan_package.tgz`.
  Withdrawing any file withdraws its revision.
- Limits: 1 MiB per text file, 512 MiB per archive, 50,000 archive members,
  and the native version limit of files per reference listing or search.

## Group

A group gives `conan` one remote over Conan repositories in order
(ADR 0099):

```json
{"name": "cpp-all", "format": "conan", "mode": "group", "access": "tenant",
 "settings": {"members": ["cpp-team", "cpp-shared"], "namespace_owners": {"zlib/": "cpp-shared"}}}
```

```bash
conan remote add cpp-all https://cratectl.example.test/conan/cpp-all
conan install --requires=greeter/1.0 -r cpp-all
```

- A recipe name belongs to its explicit namespace owner, or else to the
  first member holding any file of it. All of its versions and revisions
  come from that member; a lower member's revisions of the same name are
  never served.
- A denied, unreviewed, deleted or incomplete owner revision keeps the name,
  so the recipe disappears rather than falling through to another member.
  Any upload of a name to a higher member takes the name; pin contested names
  with `namespace_owners`.
- Listings, package search, reference search and downloads follow the owner.
  The group's and the owner's review policy apply, and readers need access
  to the group and the owning member.
- `conan upload` to a group answers `405`; upload to a hosted member.

To mirror a group, point a hosted Conan replica at the group's
[pull feed](replication.md). Give its reader access to the group and
each member. Only the selected hosted owner supplies a recipe name.
Mirror proxy caches separately. A missing or withheld manifest binding
withdraws that revision. If the recipe disappears, its packages and
metadata disappear with it. Once approval restores the complete revision,
run another pull to restore the files at the replica.
- Members may also be Conan proxies. A proxy member serves only recipes that
  no hosted member holds, whatever the order, so a public remote cannot
  shadow a private recipe. A name pinned to a hosted member with
  `namespace_owners` never comes from a proxy.

## Proxy

A proxy gives `conan` one remote over an upstream Conan 2 remote with the
revisions capability (ADR 0101):

```json
{"name": "cpp-remote", "format": "conan", "mode": "proxy", "access": "tenant",
 "settings": {"upstream": {"url": "https://conan.example.test/", "networks": ["203.0.113.0/24"],
  "credential_ref": "cpp-remote-token", "authentication": "bearer"},
  "cache": {"fresh_seconds": 300, "stale_seconds": 86400, "negative_seconds": 30}}}
```

```bash
conan remote add cpp-remote https://cratectl.example.test/conan/cpp-remote
conan install --requires=zlib/1.3.1 -r cpp-remote
```

- The configured credential reference is sent to the upstream as a bearer
  token; the client's own credential never is.
- A revision is filled as a client uploads one: its files first, each
  inspected with the upload rules, then its manifest, which must hash to the
  revision and verify against those files. A revision that does not verify
  fails with `502` and is never listed.
- Once a manifest is cached, it and every file it bound never change; a
  remote that later sends other bytes cannot replace them.
- `revisions` lists the upstream's revisions newest first. Denying or
  deleting any cached file of a revision withdraws it, and `latest` falls
  back to the next revision. Under required review only complete cached
  revisions whose files are all allowed are listed: request a revision's
  `files` to cache it, review its files, then install.
- Reference search (`conan search`) adds the upstream's own answer, cached
  under the cache policy, so recipes not cached yet are found; package search
  and revision lists show only cached revisions.
- During a transient upstream outage, cached catalogs and complete revisions
  remain available within their fresh and stale windows, including after a
  daemon restart. Current review, denial and deletion rules still apply.
  If a required file has passed its stale deadline, retry after the upstream
  recovers.
- `conan upload` and `conan remove` answer `405`.

## Metadata and signature files

A recipe or package revision can hold metadata files: the files Conan keeps
in a revision's metadata folder, such as build logs and SBOMs, and the
signature files a publisher's signing plugin writes under `metadata/sign/`.
Conan uploads them with each new revision, or later with
`conan upload --metadata`. `conan install` downloads `metadata/sign/` and
runs the client's verify plugin; `conan download --metadata=PATTERN`
downloads the rest.

cratectl stores metadata files as inert bytes outside the manifest and
never signs or verifies them; the client's plugin verifies its publisher's
signatures. A metadata file is listed and served with its complete revision
and, like the revision's other files, never changes: other bytes for a
stored metadata file answer `409`. Names are `metadata/` and one to eight
components of letters, digits, `_`, `.`, `+` and `-`, not starting with a
dot, at most 512 bytes; each file is at most 64 MiB. Proxies carry up to 64
metadata files per revision from their remote, leaving out any the remote
lists but cannot serve, and replicas copy them with the revision.

Conan 2.35 signs only on request: run `conan cache sign` before
`conan upload`.

## Limits

Package search and revision lists through a proxy show only cached
revisions. Groups and proxies answer `conan remove` with `405`, and
`checksum_deploy` deduplication is not implemented.
