# Conan repositories

A hosted repository with `format: conan` serves Conan 2 recipes and binaries
to the stock `conan` client at `/conan/REPOSITORY`.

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

A group gives `conan` one remote over hosted Conan repositories in order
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

## Limits

Groups take hosted members only. Proxies, metadata and signature files and
replication are not implemented.
