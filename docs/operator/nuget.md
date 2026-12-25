# NuGet development path

Hosted NuGet push, version indexes and package/Nuspec retrieval are implemented.
Actual native Linux PostgreSQL/race and stock dotnet journeys pass on clean
[dfc9381](../../evidence/2026-11-03/nuget-dfc9381-checkpoint.json), using SDK10.0.403
and owned inert package/dependency fixtures. These runtime journeys use an
explicit isolated loopback HTTP test profile. The complete NuGet family, native
production TLS and other client platforms remain unqualified. The named NuGet
Chromium operator flow passes on
[9e6d980](../../evidence/2026-11-03/nuget-browser-9e6d980-checkpoint.json), including
five fresh repetitions; other browsers and complete accessibility remain open.
The earlier library checkpoint retains its separate scope.

Create a hosted `nuget` repository through the repository API or console. The
feed URL is `https://REGISTRY/nuget/REPOSITORY/index.json`. Use a reader service
credential for restore and a writer service credential for push. Trust the
operator's CA through the client's normal trust configuration.

Save a private `NuGet.Config`, readable only by its owner:

```xml
<configuration>
  <packageSources>
    <clear />
    <add key="cratectl" value="https://REGISTRY/nuget/REPOSITORY/index.json" />
  </packageSources>
  <packageSourceCredentials>
    <cratectl>
      <add key="Username" value="token" />
      <add key="ClearTextPassword" value="%CRATECTL_READER_TOKEN%" />
    </cratectl>
  </packageSourceCredentials>
</configuration>
```

PowerShell 7 publishes and installs modules with its bundled PSResourceGet.
Register it once with `Register-PSResourceRepository
-Name cratectl -Uri https://REGISTRY/nuget/REPOSITORY/index.json -Trusted`,
publish with `Publish-PSResource -Path MODULE -Repository cratectl -ApiKey
$token`, and install with `Install-PSResource -Name MODULE -Repository
cratectl -Credential $credential`, where the credential's user is `token` and
its password is a reader token. PowerShell checks a manifest's
`RequiredModules` against the modules installed locally, so install those
before publishing. PSResourceGet resolves through a feed's registrations,
which hosted feeds and groups serve, and proxies serve when they name their
remote's registration resource (see below). It finds and installs exact names
only: with any feed other than nuget.org, Artifactory, GitHub Packages and
MyGet it refuses name wildcards, tags and find-all, so it never searches.

Supply the environment variables from your private secret provider. The pinned
SDK can read the publish key directly from `NUGET_API_KEY`.
[NuGet publish authentication](https://learn.microsoft.com/en-us/nuget/nuget-org/publish-a-package)

```sh
dotnet restore --configfile /private/path/NuGet.Config
NUGET_API_KEY="$CRATECTL_WRITER_TOKEN" dotnet nuget push PACKAGE.nupkg \
  --source cratectl --configfile /private/path/NuGet.Config --skip-duplicate
```

nuget.exe reads the same configuration file, on Windows or with Mono:

```sh
nuget push PACKAGE.nupkg -Source cratectl -ApiKey "$CRATECTL_WRITER_TOKEN" -ConfigFile NuGet.Config
nuget install PACKAGE -Source cratectl -ConfigFile NuGet.Config -OutputDirectory packages
nuget restore packages.config -PackagesDirectory packages -ConfigFile NuGet.Config
```

Chocolatey keeps its own list of sources. A writer token there serves for reading
and for the read that comes before a push:

```sh
choco source add --name=cratectl --source=https://REGISTRY/nuget/REPOSITORY/index.json --user=token --password="$TOKEN"
choco push PACKAGE.nupkg --source=https://REGISTRY/nuget/REPOSITORY/index.json --api-key="$CRATECTL_WRITER_TOKEN"
choco install PACKAGE --source=cratectl
choco upgrade PACKAGE --source=cratectl
```

Chocolatey 2 does not know the resource name `RegistrationsBaseUrl/3.6.0`. The
service index therefore also names the registrations `RegistrationsBaseUrl/Versioned`,
as nuget.org does. Chocolatey caches the service index for 30 minutes; run
`choco cache remove` after changing the source. Outside Windows it installs only
packages of templates, whose names end in `.template`.

Push through the configured source. `dotnet nuget push` reads the service
index before it sends the package, and only a configured source's
credentials reach that read. A feed URL as `--source` with no matching
configuration reads the index anonymously, and cratectl refuses that read
with 401. A writer token in `CRATECTL_READER_TOKEN` serves for the read.

## Flat-container proxy

Set `format` to `nuget` and `mode` to `proxy`. Set `settings.upstream.url` to
the upstream's `PackageBaseAddress/3.0.0` base URL from its service index. Then
point `dotnet restore` at the cratectl feed URL above. The cratectl service index
advertises its own flat-container URLs, its registrations when it names the
upstream's registration resource, and its search when it names the upstream's
search resource (below). Symbols remain open in this proxy scope.
[NuGet PackageBaseAddress](https://learn.microsoft.com/nuget/api/package-base-address-resource)

To verify an upstream service index during cache fills, set
`settings.nuget_service_index` to `true` and set `settings.upstream.url` to
the exact V3 service-index URL. Add its approved package base as the single
`settings.download_sources` entry with its own address allowlist and credential
reference when needed. A changed advertised address fails before the proxy
contacts the package source. Update the settings through the source
configuration API after independently verifying the new address.
[NuGet service index](https://learn.microsoft.com/en-us/nuget/api/service-index)

With `settings.cache.require_checksum` enabled, the upstream must supply a
base64 SHA-512 sidecar at the package URL plus `.sha512`. The proxy bounds and
validates each package, checks the archive's package ID and normalized version,
and serves the Nuspec embedded in the retained package. An integrity failure or
an attempt by the same source revision to replace an admitted coordinate blocks
that transfer. An upstream checksum confirms content integrity for transport.
Archive and checksum validation leave the digest unassessed for review.

For a repository requiring review, the flat-container index lists a version
never stored, and its first `.nupkg` request stores the package for review and
is denied (first-request quarantine, ADR 0173). The version is then withheld
until an authorized operator, or an assessment, allows that digest. An allowed
version is advertised only while its catalog and approved package receipts are
current.

To hold new versions by their upstream publication time
(`"maturity_clock": "published"` in the vulnerability policy), name the
upstream's registration resource. The proxy then reads each stored version's
`published` time from its registration leaf:

```json
{"settings": {"upstream": {"url": "https://api.nuget.org/v3-flatcontainer/", "networks": ["0.0.0.0/0", "::/0"]},
              "nuget_registration": {"url": "https://api.nuget.org/v3/registration5-gz-semver2/", "networks": ["0.0.0.0/0", "::/0"]}}}
```

Current cached denials, retired references and known failed or missing
package coordinates are omitted from the projected index. The common cache and
digest-decision APIs apply to proxy references.

### Registrations through a proxy

A proxy that names its remote's registration resource in
`settings.nuget_registration` also advertises `RegistrationsBaseUrl/3.6.0`
and serves registrations, so PowerShell can find and install through it
(ADR 0215). Entries cover the versions the flat container lists under current
policy, and every URL names the proxy. A version the proxy has stored is
described by its own validated nuspec, without an origin request, so it still
resolves while the remote's registrations are down. Any other version is
described by the remote's registration catalog entry, which must name the same
package.

The proxy caches the registration index and all its pages together under
`nuget-catalog/registration/<lowercase-id>` (ADR 0230). Freshness is
limited by `settings.cache.fresh_seconds` and the shortest lifetime of any
page. The flat listing has its own lifetime. When both are fresh, a client
can list versions through the proxy or a group after restart during an
outage. Downloading a package for the first time still needs the upstream.

Use `Cache-Control: no-cache` to refresh the listing and any required remote
descriptions. An expired registration or failed refresh cannot serve stale
descriptions, even with `stale_seconds` enabled. A required refresh that
encounters an upstream 503 returns 502. Ordinary requests observe the
two-second failure retry window. An explicit refresh can retry sooner.
An installation that intentionally allows caching an upstream's
`no-store` responses must opt in with `settings.cache.allow_no_store`.

### Search through a proxy

A proxy that names its remote's search resource (`SearchQueryService`) in
`settings.nuget_search`, by its exact URL, advertises it and answers
`dotnet package search` (ADR 0216):

```json
{"settings": {"nuget_search": {"url": "https://azuresearch-usnc.nuget.org/query", "networks": ["0.0.0.0/0", "::/0"]}}}
```

The proxy forwards only `q`, `skip`, `take`, `prerelease` and `semVerLevel`
to that URL and refuses redirects. Of each result it keeps the versions its
flat container lists under current policy, and drops a result with none;
every URL names the proxy, and download counts are not passed on. A failed
or malformed remote search fails with 502. The total is the remote's, so it
can count results that policy removed. Searches are not cached.

## Ordered groups

Set `mode` to `group` with ordered NuGet `settings.members`. The first member
with a current catalog or a retained package reference owns that package ID.
Use a canonical lowercase ID followed by `/` in `settings.namespace_owners`
to send that ID directly to a particular member. Different members can supply
different dependencies through the same group endpoint.

The group applies its own review requirement and the selected member's review
and grants. A consulted higher-priority proxy must have a current native
catalog before the group can publish a version list or admit exact bytes. An
outage, denial, or retirement stays attached to the package's selected source.
An explicit upstream absence allows fallback only when the higher-priority
member has no retained reference for that package at the current source
revision. Each group uses the same `/nuget/REPOSITORY/index.json` client URL
and exposes flat-container restore and registrations. A group's registrations
come from the member that owns a package, under the group's URLs, for the
versions its flat container lists. A package owned by a proxy without a
registration resource has none (404).

A group also answers searches over its members in order, a hosted member's
catalog and a proxy member's remote search (a proxy without
`settings.nuget_search` contributes nothing). Each package ID is listed once,
with the versions and description of the member that owns it; another
member's description of a package it does not own is never shown. Paging
covers the first 1,000 results, and the total is the sum of the members'
totals.

## Hosted publication and discovery

The API key is authoritative for native push and unlist/relist, even when the client's source
configuration also supplies Basic credentials. It is ignored on read and
management routes. Duplicate coordinates return 409; publishing cannot restore
a retired reference. A repository requiring review hides unassessed versions
and blocks package and manifest reads until an exact-digest decision permits
them. An archive passing inspection remains unassessed for security purposes.

Materialized references use `nuget-packages/ID_KEY/VERSION_KEY.nupkg`. Inspect
the exact digest in the package inventory before common hold/delete/restore
operations. Restore checks retained bytes and preserves the current security
decision.

Native unlist/relist has named actual PostgreSQL/race and stock-dotnet proof on
[83ca290](../../evidence/2026-11-03/nuget-83ca290-checkpoint.json), using the same
owned inert packages and isolated loopback HTTP profile. `dotnet nuget delete`
records the version as unlisted:

```sh
dotnet nuget delete PACKAGE_ID VERSION --non-interactive \
  --source https://REGISTRY/nuget/REPOSITORY/index.json --api-key=" $CRATECTL_WRITER_TOKEN"
```

The space before the key keeps dash-leading values out of the pinned delete
command's option parser. The HTTP parser removes this optional field whitespace
before authenticating the exact key.

The flat version index, original package and original Nuspec remain available to
authorized pinned consumers. Current review/policy decisions still govern reads.
The native relist operation is an empty authenticated `POST` to
`/nuget/REPOSITORY/api/v2/package/PACKAGE_ID/VERSION`. Repeated unlist/relist requests
succeed. An active hold blocks a listing transition; a retired reference must go
through the common verified restore operation. Relisting cannot resurrect it.
Modern registration/search are implemented but await their new actual GitHub
PostgreSQL and stock-client qualification. Search omits unlisted versions;
registration retains permitted dependency metadata with `listed: false` for
pinned consumers. The administrative inventory exposes retained state to
authorized operators.

Discover packages with the ordinary client:

```sh
dotnet package search PACKAGE_TERM --configfile /private/path/NuGet.Config \
  --source https://REGISTRY/nuget/REPOSITORY/index.json --format json
```

Search matches a literal case-insensitive substring in the latest eligible
version's ID, title, description and tags. It defaults to stable SemVer 1
versions; `--prerelease` includes prereleases and modern clients opt into SemVer 2.
The native query endpoint accepts `q`, `skip`, `take`, `prerelease` and
`semVerLevel`. It reports total package-ID matches before pagination. Required
per-version download counts use zero because cumulative downloads are not yet
tracked. It does not claim publisher ownership or security approval.

The service index advertises gzip `RegistrationsBaseUrl/3.6.0`, containing
SemVer 2 versions, and `SearchQueryService/3.0.0-beta` (with the base and RC aliases). Registration pages retain
declared framework/dependency data with numeric version ordering. Legacy
registration hives and package-type search remain unfinished.

Older packages may return `nuget_catalog_rebuild_required` during search. An
administrator can open **Repositories → Rebuild discovery** for a hosted NuGet
repository. Enter a reason and batch size, then select **Preview batch**. Review
the examined/changed counts before **Rebuild this batch**. Each batch is atomic;
the preview is an observation and apply reads current state again. Confirmed
receipts expose the exact resume path. Use **Continue to next batch** until the
end, then **Check again from beginning** to include earlier concurrent publishes.
Closing between confirmed batches preserves completed work. If a response is
lost, use **Retry same request**; save its displayed request identity and body
before closing without confirmation. The console keeps no durable browser copy.
This console maintenance journey passes in the full native suite and five fresh
GitHub PostgreSQL/Chromium repetitions on
[09e641c](../../evidence/2026-11-03/github-09e641c-checkpoint.json).

An administrator previews a batch by POSTing this JSON to
`/api/v1/repositories/REPOSITORY/nuget/reindex` with their normal Bearer credential:

```json
{"limit":100,"after_path":"","dry_run":true,"reason":"Rebuild discovery from retained validated manifests"}
```

Save that JSON privately and use the normal management CLI:

```sh
cratectl --config /private/path/admin-client.json --method POST \
  --path /api/v1/repositories/REPOSITORY/nuget/reindex \
  --body-file /private/path/nuget-preview.json
```

For apply, save `dry_run:false` in a separate private request file and add
`--idempotency-key YOUR_UNIQUE_BATCH_KEY`. Retain that exact file and key until
the batch is confirmed; every next batch needs its own key.

Inspect `examined`, `changed`, `after_path` and `more`. Apply the same batch with
`dry_run:false` and a new 8–128 character `Idempotency-Key`. Retry an applied
batch with the same key and request bytes. Use the returned `after_path` with a
new key for the next batch while `more` is true. Repeat from the beginning to
include packages inserted before an earlier cursor. Reduce `limit` if the
metadata byte budget is exceeded. A failure rolls back the whole batch; a full
event queue requires worker/queue recovery before retry. A malformed retained
manifest requires inspection of that immutable package. Rebuilding changes only
derived discovery metadata; it preserves bytes, listing, creation time and
current security decisions. Stopping between batches leaves completed receipts
durable. No schema migration or automatic primary rebuild is required.

The dependency-set repair advances the derived catalog profile from v1 to v2.
Older projections must use the same explicit rebuild procedure above. Pinned
package bytes remain intact; the change does not approve an artifact or change
its current review/security decision. The new dependency projection still
requires native GitHub replay before a broader compatibility claim.

Operator budgets are `--nuget-upload-bytes` (64 MiB default, maximum 1 GiB),
`--nuget-expanded-bytes` (256 MiB default, maximum 1 TiB), and
`--nuget-file-budget` (10,000 default, maximum 16,384). The global object-store
upload ceiling also applies. Request overhead is limited to an additional 1 MiB;
manifests remain limited to 1 MiB and physical ZIP directory bytes to 16 MiB.
Complete indexes use the native version and metadata budgets. An over-budget
index fails with 503 rather than omitting versions.

Only hosted ZIP32/store/deflate packages within the documented ID transport
profile are admitted. Legacy registration, richer search, symbols, full signature
and dependency metadata handling, Unicode identity aliases and other clients
and native platforms remain required work. Do not infer full format support or
release readiness from the presence of these endpoints.

Version-precedence work now adds stable numeric core/release ordering and a
cancellation-aware sort, beneath the existing caller limits and a 100,000-key /
64 MiB hard safety ceiling. The comparator and 1/2/10 PostgreSQL regression pass
on both native Linux architectures at
[189a6ae](../../evidence/2026-11-03/nuget-189a6ae-checkpoint.json).
Stored version keys and package bytes are unchanged.
