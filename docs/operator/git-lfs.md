# Git LFS repositories

A hosted repository with `format: git-lfs` stores Git LFS objects for Git
repositories hosted elsewhere. Stock `git` and `git-lfs` use it through the
batch API at `/lfs/REPOSITORY`.

```json
{"name": "assets", "format": "git-lfs", "mode": "hosted", "require_review": false}
```

## Configure a project

Commit `.lfsconfig` so that every clone sends objects to cratectl:

```bash
git config -f .lfsconfig lfs.url https://cratectl.example.test/lfs/assets
git add .lfsconfig .gitattributes
```

Git LFS asks Git's credential helper for `https://cratectl.example.test`.
Store any username with a reader token as the password for clones and pulls,
or a writer token for pushes. Keep tokens in the credential store, never in
`.lfsconfig` or the URL.

## Behaviour

- Pushing uploads each new object through a five-minute transfer grant, then
  verifies it. Objects the repository already holds are skipped.
- Bytes must hash to their object ID and match its size, or they are refused
  and nothing commits.
- Only SHA-256 object IDs and the basic transfer adapter are supported.
- Readers can download but not upload.
- Denied, unreviewed and deleted objects are refused per object, so checkout
  of those files fails. Approve, deny, delete and restore objects with the
  usual decision and lifecycle APIs; their paths are
  `objects/OID[0:2]/OID[2:4]/OID`.
- File locking is not implemented. `git push` prints a warning that the
  server does not support the locking API. Set
  `git config lfs.https://cratectl.example.test/lfs/assets.locksverify false`
  to silence it.

## Proxy a remote LFS server

A proxy serves another LFS server's objects from cratectl's cache. Its
upstream URL is the remote LFS endpoint: for a Git host, usually the
repository URL followed by `.git/info/lfs`. Remote servers often send
downloads to a storage host. Add each storage authority as a download
source, with `allow_signed_query` where its URLs carry a signed query.

```json
{"name": "assets-remote", "format": "git-lfs", "mode": "proxy",
 "settings": {
   "upstream": {"url": "https://git.example.test/team/assets.git/info/lfs/",
                "networks": ["198.51.100.0/24"], "credential_ref": "assets-lfs",
                "authentication": "basic"},
   "download_sources": [{"url": "https://storage.example.test/lfs/",
                         "networks": ["203.0.113.0/24"], "allow_signed_query": true}],
   "cache": {"fresh_seconds": 300, "stale_seconds": 604800, "negative_seconds": 30}}}
```

Point readers at the proxy, locally or in `.lfsconfig`:

```bash
git config lfs.url https://cratectl.example.test/lfs/assets-remote
git lfs pull
```

- An uncached object is fetched when a client downloads it. It is kept only
  if its bytes hash to its object ID; otherwise the download fails with
  `502` and nothing is cached.
- Transfer actions outside the upstream URL and the download sources are
  never followed. The remote's credential goes only to the upstream URL.
- Cached objects never change, are never fetched again, and are served while
  the remote is down.
- An object the remote reports missing answers `404` for `negative_seconds`.
- Uploads answer `405`; push to the remote or a hosted repository.
- Deny, delete, restore and review cached objects as hosted ones. A review
  proxy holds each fetched object until it is allowed.
