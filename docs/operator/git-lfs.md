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
- Writers lock files with `git lfs lock PATH` and release them with
  `git lfs unlock PATH`; `git lfs locks` lists them for any reader. Before a
  push, git-lfs asks cratectl which locks belong to others and refuses to
  push a file someone else has locked. Only a lock's owner may release it;
  an administrator may release any lock with `git lfs unlock --force PATH`.
  Locks cover every branch.
- git-lfs lists locks where it downloads, and takes and releases them where
  it pushes. A proxy lists its remote's locks with its own credential, and a
  group lists the locks of the members the reader may read (ADR 0221). If
  the remote fails, the listing fails rather than showing fewer locks.
  Lock where you push, the hosted repository or the remote: proxies and
  groups take no locks.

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
  A remote deletion gives a per-object `410` on subsequent batches during
  that window. The transfer that discovered the deletion returns `404`
  with code `artifact_deleted`.
- Uploads answer `405`; push to the remote or a hosted repository.
- Deny, delete, restore and review cached objects as hosted ones. A review
  proxy holds each fetched object until it is allowed.
- A proxy is a replication source of the objects it cached (ADR 0197): a
  hosted replica pulls them from its feed, and a denial at the proxy
  withdraws an object from the replica on its next pass. See the replication
  guide.

## Read through an ordered group

Create a group after creating the hosted repository and proxy above. In
the console, choose **Git LFS objects**, then **Group**, and enter the
member names in priority order. The equivalent repository request is

```json
{"name": "assets-all", "format": "git-lfs", "mode": "group",
 "settings": {"members": ["assets", "assets-remote"]}}
```

Give readers access to the group and every member. Keep the Git remote
unchanged. For a checkout that also publishes to the hosted repository, set
a separate LFS push URL.

```bash
git config lfs.url https://cratectl.example.test/lfs/assets-all
git config lfs.pushurl https://cratectl.example.test/lfs/assets
git lfs pull
```

The group accepts downloads only. The first member holding the SHA-256
object ID controls the download. A missing hosted object or a verified
remote absence lets the next member answer. A denial, outstanding review or
deletion stops lookup. Inspect the physical repository in the transfer's
`X-Cratectl-Repository` header for successful downloads. Apply review and
lifecycle actions there.

An unavailable remote or an integrity failure also stops lookup with `502`,
unless the group's settings include `"git_lfs_failover": true` (ADR 0228).
Then a proxy member whose remote fails during a download, or delivers bytes
that do not hash to the object ID, is passed over to the next member,
because an object ID names exact bytes. Failover passes over only a proxy
that holds no copy of the object and would serve any verified object on
arrival: it requires no review, has no signature or vulnerability policy
and has not denied the object. Any other member's failure, or a failure
when no later member holds the object, still answers `502`. List mirrors of
the same objects, or proxies of independent Git hosts that hold them, as
later members to keep downloads working while one host is down. Leave
failover off when the group must follow a remote's deletions, which a
remote cannot report while it is down.

To bind one object to a single member, add `namespace_owners` to the group
settings. Use its full lowercase SHA-256 ID followed by a slash as the key
and an existing member name as the value. This rule has no fallback, even
when the selected member lacks the object. Branch and file names cannot
select members because the LFS transfer identifies an object by digest.

An uncached proxy lookup runs when the client redeems its download action.
If the group order changes during checkout, repeat `git lfs pull` to obtain
new actions. If the remote recovered after a failed request, wait for the
two-second failure cache to expire first.

## Find an object by ID

Use **Packages** to select a group and search by full or partial SHA-256
object ID. The **Source** field identifies the member that currently owns
the object. **Inspect** repeats selection with current permissions. Open
the physical repository to change a decision or manage retention.

The management CLI uses the same live view. Set `OID` to the SHA-256 value
from a Git LFS pointer, without the `sha256:` prefix.

```sh
cratectl --url https://cratectl.example.test --token-file /private/reader.token \
  --method GET --path "/api/v1/repositories/assets-all/artifacts?q=$OID&limit=50&metadata=omit"
```

Search compares the path and digest as case-insensitive literal text. The
response includes the physical repository, path, digest and size. Follow
the returned `next` cursor with the same query even if a page is empty.
Each page checks at most 1,000 member locations. A reader needs access to
every member. Group searches apply the same policy to administrators.

Search never fetches a remote object. A preferred proxy without a current
binding hides the object until a client downloads it or establishes a
current absence. A deletion or denied copy also hides lower copies. Group
search cannot list Git file names or branches, which live on the Git remote.
