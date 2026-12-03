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
