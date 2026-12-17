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
- `conan remove` is refused (405). Approve, deny, delete and restore files
  with the decision and lifecycle APIs. Paths look like
  `conan/words/1.0/_/_/RREV/export/conanfile.py` and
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
- Reference and package search show only cached revisions.
- Cached catalogs and revisions are served within the fresh and stale windows
  while the upstream is down.
- `conan upload` and `conan remove` answer `405`.

## Limits

Groups take hosted members only; a proxy cannot be a group member. Conan 1
remotes, the upstream's search, metadata and signature files and replication
are not implemented.
