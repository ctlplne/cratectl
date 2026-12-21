# Conda channels

Create a repository with `format: conda` and `mode: hosted`. The channel
root is `/conda/REPOSITORY/`. Give publishers write access and consumers read
access. If the channel requires review, approve the exact SHA-256 before a
consumer can discover or download it.

## Publish an archive

Upload the original `.tar.bz2` or `.conda` to its exact coordinate with a
scoped writer configuration. The filename and subdirectory must agree with
`info/index.json`.

```sh
cratectl --config /private/path/writer.json --method PUT \
  --path /conda/REPOSITORY/linux-64/PACKAGE-VERSION-BUILD.tar.bz2 \
  --upload-file PACKAGE-VERSION-BUILD.tar.bz2
```

A successful upload returns the archive SHA-256 in `X-Checksum-Sha256`.
Publishing different bytes to an existing coordinate returns a conflict.
The archive limit is 64 MiB compressed and 256 MiB expanded across its
components. A `.conda` file uses the version 2 ZIP layout with two separate
Zstandard-compressed tarballs. The ZIP directory stays within the 32-bit
layout. The bounded 64-bit local sizes used by the standard Python writer
must match that directory. The reader accepts regular files and directories,
limits `info/index.json` to 128 KiB and leaves package scripts and serialized
contents opaque. Dependencies and constraints use the package-name, version
and optional build form within the configured channel.

## Consume with micromamba

Keep the reader credential in a private file. The scheme, host, port and
channel path below should match the operator’s TLS endpoint. The example
fetches and extracts archives into the package cache without linking them
into an environment.

```sh
CHANNEL=https://registry.example/conda/REPOSITORY/
micromamba auth login "$CHANNEL" --username token --password-stdin < /private/path/reader.token
micromamba create --download-only --name cratectl --override-channels \
  --channel "$CHANNEL" --ssl-verify /private/path/ca.crt PACKAGE
```

The channel serves `repodata.json` and `current_repodata.json` for each
recognized native subdirectory and `noarch`. Both use the same current
review and retained reference rules. Legacy and modern files appear in
`packages` and `packages.conda` respectively. Each record includes its original
size and SHA-256, with MD5 for older client compatibility. A denied or
retired archive disappears from the next index. Restoration requires the
retained exact bytes and the current lifecycle revision.

To discover approved builds with the same channel credential and trusted CA,
use the stock client's search command. A fresh index fetch reflects current
review decisions; a cached client index can lag until refreshed.

```sh
micromamba search --override-channels --channel "$CHANNEL" \
  --ssl-verify /private/path/ca.crt --repodata-ttl 0 PACKAGE
```

## Retire and recover a version

For a hosted channel, `keep_last` counts package versions across builds and
subdirectories. The first upload of each version determines its order.
Preview the affected paths, including builds for other platforms, before
approving retirement. Run the search above to check which builds remain.

Review enabled schedules before [restoring retired paths](native-lifecycle.md).
Restore each required build by digest and revision. Use a fresh client
cache and an exact version in `micromamba create --download-only` to check
the dependency graph. A [purge](storage-inventory.md#collect-retired-content)
permanently closes the restore window for each selected path. A later
reclamation can then remove unreferenced bytes.

## Proxy a configured Conda source

Create a `format: conda`, `mode: proxy` repository with one exact
`settings.upstream` URL and an optional credential reference. The upstream
base path must be the channel root. cratectl requests each platform's plain
`repodata.json` from that path, checks a bounded record set and requires both
SHA-256 and MD5 for every advertised archive. It accepts original `.conda`
and `.tar.bz2` files up to 64 MiB and rejects upstream `base_url` overrides;
downloads stay at the configured authority. Origins with missing checksums or
repodata version 2 are currently rejected rather than treated as clean.

The direct client-facing index uses a version 2 `base_url` containing the
platform catalog digest. An archive fetched through that URL must match the
source's size, SHA-256 and MD5, pass archive inspection, and still belong to
the current catalog. Authenticated micromamba 2.9.0 reconstructs package
addresses from its configured channel root. Resolve a pinned channel that
includes the source revision and both native and `noarch` catalog digests:

```sh
CHANNEL=$(cratectl --config /private/path/reader.json \
  --path '/conda/PROXY/snapshot.json?subdir=linux-64' | jq -er '.channel')
micromamba auth login "$CHANNEL" --username token --password-stdin < /private/path/reader.token
micromamba create --download-only --name cratectl --override-channels \
  --channel "$CHANNEL" --ssl-verify /private/path/ca.crt PACKAGE
```

Choose the consumer's native subdirectory in `subdir`. A changed native or
`noarch` catalog invalidates the entire pinned channel, including its old
archive URLs. Current digest denial removes an entry from metadata and
refuses its pinned URL. Resolve a new channel after a source change.

Fresh cached catalogs and verified archives remain available during an
upstream outage. Once either catalog's freshness expires, cratectl attempts
revalidation and returns `502 upstream_unavailable` if the source is down.
It also refuses old pinned archive URLs. A configured `stale_seconds` window
does not authorize an expired Conda solver graph. Inspect the repository's
retrieval state, restore the configured upstream, and resolve a new channel.
If the origin confirms both catalogs unchanged with conditional `304`
responses, the original catalog digests and pinned channel remain valid. If
either catalog changes, use the new channel returned by `snapshot.json`.
If a client cancels an archive fetch mid-transfer, the fill it started goes
on (ADR 0198). The archive is verified and cached when the origin finishes,
and a retry joins the fill or reads the cached archive. If the origin stops
mid-transfer instead, cratectl discards staged partial bytes and leaves no
package reference. That failed retrieval can return `502` during its short
retry backoff. After the source is healthy, retry the pinned URL; an
authorized request with `Cache-Control: no-cache` forces revalidation
immediately. Keep using the same pinned channel only while
both catalogs still match; otherwise resolve a new one.
After a complete archive is cached and verified, ordinary HTTP byte ranges
allow a client to resume its download from a known offset. The two responses
must join into the original checksum-bound bytes. A canceled upstream fill
never becomes a source for range responses.
If a downstream HTTP connection closes after receiving a prefix, request
`Range: bytes=OFFSET-` from the same pinned archive URL, where `OFFSET` is the
number of bytes already retained. The `206` response must start at that byte;
verify the joined archive against its advertised SHA-256 before using it.
In a local macOS ARM64 test with micromamba 2.9.0, cratectl closed a cached
archive response after half its bytes. The client retried the full archive
with a second authenticated GET, cached the exact SHA-256 bytes, and caused no
new upstream fetch. It sent no `Range` request. Plan for a full retry with
that client version; the manual `206` recovery path above remains available
to clients that retain a partial file and send a byte range.

If the proxy requires review, its index hides each archive until cratectl has
fetched and inspected its original bytes and an administrator has approved
that exact digest. A request to the digest-pinned archive URL can populate
the cache but returns a denial while review is pending. Review both the
native package and any `noarch` dependencies before asking a stock client to
solve the graph. A later denial removes the archive from fresh metadata and
refuses the pinned URL. Local stock micromamba qualification covers inert
legacy and modern native plus `noarch` graphs, including approval of a modern
graph. Both original Linux CI runners selected `linux-64` in download-only
mode. A local macOS ARM64 client also selected `osx-arm64`, downloaded and
linked a pinned script-free modern app and `noarch` dependency, and retained
their exact text payloads. A local macOS ARM64 normal/race replay also started
two fresh `cratectld` processes against the same PostgreSQL and blob state
while the origin was unavailable; each served the pinned graph to a fresh
client. Both original Linux x64 and ARM64 normal/race jobs also passed that
source.

A process crash during an upstream archive fill publishes nothing. The
retrieval row keeps the dead process's lease until `--proxy-lease` (default
150 seconds) expires, and no archive reference exists. Until then, readers of
that archive get a retryable busy response. The next request after expiry
starts a new retrieval generation, fetches the complete archive again and
verifies it against the catalog. A crash while reading a platform catalog
behaves the same way: the catalog is buffered in memory and nothing is staged
or published, so the next process pins a freshly fetched catalog. Local macOS
ARM64 replays killed a real `cratectld` after half of an archive and after half
of a native catalog. Each restart served the exact bytes to a fresh stock
micromamba. The killed process leaves its partial staging
file under the tenant's `staged/` directory. It is never a reference, and the
storage inventory job reports it as a temporary file; automatic reclamation is
not yet implemented. Broader origin layouts and additional native platform
installs remain open. Proxy members of ordered groups are described below.

## Consume an ordered group

Create a repository with `format: conda`, `mode: group` and an ordered
`settings.members` list of hosted or proxy Conda channels. Readers need access
to the group and every member. Publish to the hosted members. The first member
that retains a package name owns its builds across platforms, including `noarch`.
An unapproved or retired build still reserves the package name. To choose a
specific source, use an exact package name followed by `/` in
`settings.namespace_owners`, with the member name as its value.

For micromamba 2.9.0 over Basic authentication, first resolve the group's
current channel URL. That client reconstructs package paths relative to the
configured channel when credentials are present. The snapshot is part of the
configured channel path, so its ordinary metadata and package requests both
carry the same binding.

```sh
CHANNEL=$(cratectl --config /private/path/reader.json \
  --path /conda/GROUP/snapshot.json | jq -er '.channel')
micromamba auth login "$CHANNEL" --username token --password-stdin < /private/path/reader.token
micromamba create --download-only --name cratectl --override-channels \
  --channel "$CHANNEL" --ssl-verify /private/path/ca.crt PACKAGE
```

Clients that honor authenticated Conda repodata version 2 download URLs can
use the group root directly. Its platform indexes include a `base_url` for
each platform snapshot. Both routes check source grants, snapshot identity
and current digest review before sending bytes. Refresh the channel snapshot
or repodata and resolve again when the registry returns `conda_snapshot_changed`.

The hosted and grouped channels serve both archive formats and plain JSON
or Zstandard-compressed `.zst` indexes for `repodata.json` and
`current_repodata.json`. The compressed indexes carry the same governed
records and snapshot binding as their JSON counterparts.

### Groups with proxy members

A proxy member contributes the records of its upstream catalogs. Ownership
needs a fixed set of catalogs to compare. Imagine a solver that read
`linux-64` and `noarch` as two separate views. It could take a package
name from the proxy in one view and from a hosted member in the other. That
is a dependency-confusion path. So a group with any proxy member serves only
a pinned platform channel, which covers one platform and `noarch` together:

```sh
CHANNEL=$(cratectl --config /private/path/reader.json \
  --path '/conda/GROUP/snapshot.json?subdir=linux-64' | jq -er '.channel')
micromamba create --download-only --name cratectl --override-channels \
  --channel "$CHANNEL" --platform linux-64 --ssl-verify /private/path/ca.crt PACKAGE
```

The returned channel has the form
`/conda/GROUP/snapshots/platform-PLATFORM/DIGEST/`. Unpinned
`PLATFORM/repodata.json` requests and a `snapshot.json` without `subdir` return
`409 conda_group_platform_channel` for such a group, with this instruction.
Hosted-only groups accept the platform channel too.

Discovery refreshes each proxy member's platform and `noarch` catalogs. Each
refresh runs under that member's own upstream credentials, allowlist, cache
policy and retrieval lease. Ownership counts every record in those two
catalogs, including records that current policy hides. A hidden record still
reserves its package name, so a lower member cannot fill the gap. The snapshot
digest binds each proxy record, including dependency metadata that an
upstream channel can patch without changing the archive. A proxy-owned
archive is fetched on first download and checked against the catalog's size,
SHA-256 and MD5 before PostgreSQL publishes the reference. Later downloads
reuse the verified cache. After the bytes are hashed, cratectl checks the
snapshot, grants, review decisions and catalog binding again in one read
transaction before it sends the response.

A group that requires review shows a proxy archive only after the archive is
cached and its digest is allowed on the proxy member. Denying that digest on
the proxy member removes the record from new snapshots and refuses old pinned
URLs. An explicit `settings.namespace_owners` entry that names the proxy keeps
that package with the proxy; it never falls back to a hosted member.

[Conda package specification](https://docs.conda.io/projects/conda/en/stable/user-guide/concepts/pkg-specs.html)
[Conda repodata version 2](https://conda.org/learn/ceps/cep-0015/)
[Conda package file formats](https://conda.org/learn/ceps/cep-0035/)
[Micromamba 2.9.0 authenticated download behavior](https://github.com/mamba-org/mamba/blob/2.9.0/libmamba/src/core/package_fetcher.cpp)
[Micromamba user guide](https://mamba.readthedocs.io/en/stable/user_guide/micromamba.html)
