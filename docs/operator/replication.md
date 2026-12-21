# Repository replication

A replica is a read-only hosted repository that copies another repository's
content through its replication feed (ADR 0109). Generic, Maven, Git LFS,
LuaRocks, Helm, RubyGems, Ansible, Pub, Terraform module, Conan, Swift,
Hugging Face, Cargo, Conda, Composer, CRAN, Go module, NuGet, npm, PyPI, OCI,
Bazel, Puppet and Chef repositories can be replicated. A replica checks each entry against its
format's publication rules before fetching its bytes. It derives Bazel, Composer,
CRAN and OCI metadata again from the verified bytes, and repeats the Go module ZIP and
info checks, as an upload would, rather than trusting the source's copy. A Go
version's ZIP, go.mod and info are three entries of one bundle: withdrawing any
of them withdraws the version. A NuGet replica inspects each package and rebuilds its
catalog itself; only the listing state comes from the source, and an unlisting
there reaches the replica on its next pass. The source may be in another cratectl
installation or another tenant of the same one.

## Source feed

Every hosted generic, Maven, Git LFS, LuaRocks, Helm, RubyGems, Ansible, Pub, Terraform, Conan, Swift, Hugging Face, Cargo, Conda, Composer, CRAN, Go module, NuGet, npm, PyPI, OCI, Bazel, Puppet or Chef repository serves a feed to credentials that
can read it:

```sh
curl --header @/private/auth.header \
  'https://source.example.test/api/v1/repositories/releases/replication/entries?limit=200'
```

Each page lists paths in order. A present entry has its digest, size, media
type, metadata, publication time and origin; a replica keeps the source's
publication time, so formats that order by it, such as Hugging Face
branches, agree with the source. A withdrawn entry has a reason: `policy` (denied
or awaiting review) or `deleted`. It has no digest. Continue with
`after=` set to the `next` value of the previous page. Withdrawn paths are
visible to every reader of the repository, as a native read of a denied path
already reveals. `replication/content?path=` serves a present entry's bytes.

npm dist-tags and OCI tags are not artifact rows: `replication/state` lists them, and
after its last page a replica sets its dist-tags to the source's, skipping
tags whose version it does not hold and removing tags the source no longer
has. A push carries them too (see Push replication). A replica parses each
OCI manifest it copies and publishes it with the descriptors it derived,
never the source's. A Python distribution's yank state travels
with its feed entry, by pull or push, and a replica keeps it.

Helm, Pub, Ansible, Swift, Conan, RubyGems and Git LFS proxies serve a feed
too (ADR 0197). It lists the files the proxy has cached at the paths a hosted
repository serves them (Helm `charts/NAME-VERSION.tgz` and its `.prov`, Pub
`packages/NAME/versions/VERSION.tar.gz`, Ansible
`collections/NAMESPACE-NAME-VERSION.tar.gz`, Swift
`packages/SCOPE/NAME/VERSION.zip` with its signature, Conan recipe and package
files under `conan/`, RubyGems `gems/FULL_NAME.gem`, Git LFS
`objects/OID[0:2]/OID[2:4]/OID`), the newest copy of each, and never
the upstream catalog or files no client fetched. Its replica is a hosted
repository of the format like any other; a replica of a proxy pulls, since push
requires a hosted source. Upstream retractions and publication times that no
cached file carries do not reach it.

Pub, Ansible, Swift, Conan and RubyGems groups serve a feed too (ADR 0202). It lists the
release files of the group's hosted members at their hosted paths, each
only from the member that owns its package by the group's own rule (the
explicit namespace owner, or else the first member holding any release of
it), so a replica receives the bytes the group serves and never a lower
member's copy of a package another member owns. Review required by the
group or the owner, and the owner's denials and deletions, withdraw
entries; content is read from the current owner. A proxy member's cache is
not in its group's feed: replicate the proxy itself for that. A replica of
a group pulls. The replica's credential must read the group and each of
its members.

A Conan group sends only complete revisions under `conan/`, including
their visible metadata. A package also needs its parent recipe. A denial
of a required file withdraws the entire revision on the next pull, even
when the file and its manifest fall on different pages.

Give the replica a reader credential of the source repository, not a writer.

## Create a replica

```json
{"name": "releases", "format": "generic", "mode": "hosted",
 "settings": {"replication": {
   "source": {"url": "https://source.example.test/api/v1/repositories/releases/replication/",
              "networks": ["198.51.100.0/24"], "credential_ref": "source-feed"},
   "interval_seconds": 300,
   "bytes_per_second": 10485760,
   "deletion": "mirror"}}}
```

- `source.url` must end in `/replication/`. Bind `credential_ref` to the
  source reader token and to that URL prefix in the runtime configuration.
- `interval_seconds` is 60 to 86,400. `bytes_per_second` is optional: 64 KiB/s
  to 16 GiB/s, or unlimited.
- `deletion` is `mirror` or `retain`. A mirror replica withdraws copies of
  paths the source deletes. A retain replica keeps them. Under either, a path
  the source withdraws by policy is withdrawn, so a denial reaches every
  replica.

A replica refuses local publication with `405 read_only_replica`.

## Private certificate authorities

If a source or push target presents a certificate from a private CA, give
the server and the worker that CA bundle:

```sh
cratectld serve --config /private/runtime.json --upstream-ca-file /etc/cratectl/upstream-ca.pem
cratectld worker --config /private/runtime.json --replication --upstream-ca-file /etc/cratectl/upstream-ca.pem
```

The bundle (PEM, at most 1 MiB) is trusted in addition to the system roots
for every upstream connection, including proxies.

## Run and inspect

An administrator of the replica runs a bounded pass:

```sh
curl --request POST --header @/private/auth.header \
  https://replica.example.test/api/v1/repositories/releases/replication/run
```

The response gives the pass generation, whether it completed, the committed
cursor, counts of each outcome and the bytes copied. A run stops after 20
pages of 200 entries or 1 GiB; run again to continue from the cursor. Add
`?pages=N&page_size=M` (1–20 and 1–500) for shorter runs. A pass that a crash or
an error interrupted resumes from the last committed page. Only one run holds
a replica at a time; another answers `409 replication_running`.

Outcomes:

| Outcome | Meaning |
| --- | --- |
| `copied` | New bytes verified against the source digest and size, then committed |
| `unchanged` | The replica already holds those bytes |
| `withdrawn` | The source withdrew the path; the replica deleted its copy through lifecycle |
| `restored` | The source presents a path again that replication had withdrawn |
| `retained` | A retain replica kept a deleted path, or an administrator deleted the replica's copy |
| `conflict` | The replica holds other bytes at the path; it keeps them and records the conflict |
| `kept` | An administrator chose to keep the replica's copy over these source bytes |
| `adopted` | An administrator chose the source's bytes; they verified and replaced the copy |
| `held` | A legal hold kept a copy the source withdrew |

`GET .../replication/status` shows the generation, cursor, last complete
pass, last error, totals and up to 100 conflicts. While the source is
unreachable or its credential is revoked, runs fail with the last error
recorded, and the replica keeps serving what it holds.

A replica refuses to read its own feed, and refuses entries whose origin
already passed through it (`replication_loop`). Each feed entry lists the
repositories it passed through, so a chain of replicas shows every hop. A
looping page is refused before any of it is applied, and the replica keeps
serving its last good copy with `replication_loop` as its last error; fix the
topology rather than retrying. Entries with 16 or more hops are refused.

## Schedule passes

An administrator enables the schedule:

```sh
curl --request PUT --header @/private/auth.header --header 'Content-Type: application/json' \
  --data '{"enabled": true}' \
  https://replica.example.test/api/v1/repositories/releases/replication/schedule
```

The worker then runs a pass every `interval_seconds`, as that
administrator. Start the worker with scheduled replication, the same
upstream credentials as the server and, for private sources, the same
private networks:

```sh
cratectld worker --config /private/runtime.json --replication \
  --upstream-credentials /private/upstream-credentials.json \
  --allow-private-upstreams 10.20.0.0/16
```

If that administrator's credential is revoked or expires, the schedule is
disabled and status shows `schedule_authorization_unavailable` until an
administrator enables it again. Disable a schedule with `{"enabled": false}`.

## Push replication

When the replica cannot reach the source, the source pushes instead. Create
a push replica, which takes no source:

```json
{"name": "releases", "format": "generic", "mode": "hosted",
 "settings": {"replication": {"mode": "push", "interval_seconds": 300, "deletion": "mirror"}}}
```

On the source, add a push target with an administrator credential of the
replica's tenant, bound to the target URL in the source's upstream
credentials:

```json
{"settings": {"replication_push": {
   "target": {"url": "https://replica.example.test/api/v1/repositories/releases/replication/",
              "networks": ["203.0.113.0/24"], "credential_ref": "replica-admin"},
   "interval_seconds": 300}}}
```

`POST .../replication/push` on the source runs one bounded push; enable its
schedule as for pull replicas. Each page goes to the replica's ingest API,
which reports the paths it lacks; only those bytes are uploaded, verified
against the page's digest and size, and the replica's cursor advances only
once it holds every entry of the page. The replica applies the same policy,
deletion, conflict and loop rules as a pull pass. A pull replica refuses
pushes (`target_conflict`), and a push replica refuses pull runs
(`replica_receives_pushes`).

After a complete entry pass, an npm or OCI source pushes its dist-tags or
tags in ordered pages. The replica applies each page and removes its own tags
in that page's key range that the page omits; the last page's range runs to
the end. Tags sent before the pass completes are refused
(`replication_entries_incomplete`).

## Conflicts

A conflict never overwrites the replica: it keeps its copy until an
administrator decides. Decide with the digests the status reports:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"path": "release/app.txt", "local_digest": "<local>", "source_digest": "<source>",
           "resolution": "adopt", "reason": "Site B is the release authority"}' \
  https://replica.example.test/api/v1/repositories/federated/replication/conflicts
```

`keep` keeps the copy and stops counting the conflict while both digests
stay the same. `adopt` makes the next pull pass, or the next push that
presents the path, fetch the source's bytes, verify them and replace the copy.
A held or deleted copy is never adopted. An empty resolution reopens the
conflict. A decision for other digests than the recorded ones is refused
(409), and a conflict over other bytes reopens. Each decision is journaled
with its author and reason, and the status lists it.

## Console

The console's **Replication** page lists the replicas and push sources among
a page of repositories, with each one's role, source or target, interval and
deletion rule. **Show replication** reads its status: when its last pass
completed and how long ago, the last attempt and last error, whether a pass
is running, its generation and cursor, the schedule, totals and open
conflicts. A replica that has never completed a pass, has a last error, or
has not completed one within two intervals is marked as behind: it serves
what it holds, and source changes, including policy withdrawals, reach it
only through a complete pass. Administrators run a pass, push, enable or
disable the schedule, and decide each conflict (keep, adopt or reopen, with
a reason) there. Repository settings are shown to administrators, so other
roles look a replica up by name and read its status without the actions.

## Limits

Formats beyond those listed are not implemented yet. Except for the Composer, CRAN, Go module, NuGet and OCI metadata it
derives again, a replica trusts its configured source's metadata for bytes it
verified by digest.
