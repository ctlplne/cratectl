# Private JetBrains plugin repositories

Use a hosted `jetbrains` repository for publication. A group can serve
multiple hosted members at one HTTPS URL. This profile supports numeric
plugin versions and explicit IDE build ranges. IntelliJ IDEA Community
2025.2.6.6 on Apple Silicon installed an inert plugin and its explicitly
named dependency from a private hosted feed, group, pull replica and
proxy. Interactive browsing, automatic dependency installation and
upgrades still need qualification.

## Set up access

Create a repository through the console or send this body to
`POST /api/v1/repositories` with an administrator credential and a fresh
`Idempotency-Key`.

```json
{"name":"team-plugins","format":"jetbrains","mode":"hosted","access":"restricted","require_review":true}
```

Grant the publisher read and write access to the hosted repository.
Grant a separate tenant reader access only to the private galleries
and their required sources. Keep the reader credential in the trusted
gateway. The [gateway decision](../adr/0233-private-galleries-and-package-formats.md)
describes the access boundary. Configure the public HTTPS origin with
`cratectld serve --public-url` so that returned download URLs route back
through that gateway.

1. Require a trusted identity and a gallery-specific grant on every
   request, including downloads. Reject unknown callers and galleries.
2. Permit only the intended gallery GET and HEAD paths. Strip incoming
   registry authorization and supply the scoped reader on the trusted
   connection. Keep the caller audit trail at the gateway.
3. Forward the build and download queries unchanged. Preserve private
   caching, conditional and range headers. Keep administration and
   upload routes separate. Never put a token in a plugin URL.
4. In the IDE's **Manage Plugin Repositories** dialog, add the
   [custom repository](https://plugins.jetbrains.com/docs/intellij/custom-plugin-repository.html)
   URL `https://gallery.example/jetbrains/team-plugins/updatePlugins.xml`.
   Ensure the gateway authentication method works with the IDE. A bare
   request without registry authentication gets 401 from cratectl.

## Publish and check a version

Use a standalone JAR with `META-INF/plugin.xml` or a ZIP containing
one plugin directory with `lib/*.jar`. Exactly one such JAR must contain
the main descriptor. See JetBrains' [plugin layout](https://plugins.jetbrains.com/docs/intellij/plugin-content.html)
and [descriptor reference](https://plugins.jetbrains.com/docs/intellij/plugin-configuration-file.html).
Cratectl inspects the archives without running any plugin. Publish
required plugins separately. The index includes the descriptor name
and up to 64 direct required plugin IDs. Built-in platform modules and
optional dependencies stay in the original descriptor.

The ID, version and `idea-version` must be direct children of
`idea-plugin`. Supply a numeric `since-build`. An optional
`until-build` may end in `.*`, following the
[IDE build range notation](https://plugins.jetbrains.com/docs/intellij/build-number-ranges.html).
The ID is case sensitive, up to 200 ASCII characters. Each dot-separated
part begins with a letter or digit and may also contain underscores
and hyphens. Versions and builds have one to six decimal components
with at most nine digits each and no redundant leading zeroes.

Publish unchanged bytes with a private header file containing the
writer's Authorization header. Use a new key for each new publication.
A retry of the same request can reuse its key.

```sh
curl --fail --header @/private/path/writer.header \
  --header 'Idempotency-Key: editor-1.10-release' \
  --upload-file editor.zip \
  https://registry.example/jetbrains/team-plugins/plugins/dev.example.editor/1.10.zip
```

For a standalone plugin, use the `.jar` extension in both paths.
The first publication fixes the bytes and packaging for that ID and
version. Changed bytes or an alternate packaging return 409. A successful
publication returns 201 with `X-Checksum-Sha256`. Review that exact digest
before allowing it. An approval is separate from a scan.

Query a particular build through the gateway with
`updatePlugins.xml?build=IU-241.100`. The feed lists the newest compatible
visible release for each ID. Without a build, it selects the highest
numeric version. Trailing zero components compare equal, with the first
stored path in byte order breaking ties. No compatible releases yields
404. Use the advertised download URL with its SHA-256 pin. If the pin
no longer matches, retrieve and review the current index. Search by ID
and version through the management endpoint
`/api/v1/search?package=dev.example.editor&version=1.10&format=jetbrains`.

## Install the plugin and dependency together

For [installation from the command line](https://www.jetbrains.com/help/idea/install-plugins-from-the-command-line.html),
give IntelliJ the required plugin IDs and the feed URL. Use a client
profile that can authenticate to the gateway. The test used a client
certificate and a private trust store.

```sh
idea installPlugins dev.cratectl.base dev.cratectl.editor \
  https://gallery.example/jetbrains/team-plugins/updatePlugins.xml
```

In the 2025.2.6.6 Community command-line client, requesting just
`dev.cratectl.editor` returned success and downloaded only that plugin,
even with the dependency listed in XML. Include both IDs. Preserve
`Content-Disposition` on the gateway so the IDE has a filename for the
standalone JAR. Check the installed files before relying on an exit status.

If the transfer stops, fix the connection and rerun the same command
with both IDs. In an isolated Community 2025.2.6.6 profile a truncated
ZIP failed installation. The next invocation installed the intact plugin
and its dependency in that profile.

## Groups and lifecycle

Supply hosted names in priority order in `settings.members`. Readers need
the group and every member. The first member retaining the plugin ID
owns all its versions, even if denied, retired or incompatible with the
requested build. An explicit `settings.namespace_owners` entry such as
`{"dev.example.editor/":"team-plugins"}` pins that ID to one member. The
group and the member both enforce review. Group downloads require the
advertised digest. Publish, retire and restore through the hosted source.

Retention ranks publications separately for each plugin ID. Restoring
a retained version can make it visible to compatible builds again. Include
dependency plugins explicitly in each release manifest. Promotion checks
the packaging and version at the target.

## Proxy a custom gallery

Set the HTTPS upstream to the directory containing `updatePlugins.xml`.
Use a dedicated upstream reader and authorize its exact URL prefix.
For example, supply the following repository settings after configuring
the credential reference and the permitted networks.

```json
{
  "name": "mirror",
  "format": "jetbrains",
  "mode": "proxy",
  "access": "restricted",
  "require_review": true,
  "settings": {
    "upstream": {
      "url": "https://source.example/jetbrains/team-plugins/",
      "networks": ["0.0.0.0/0", "::/0"],
      "credential_ref": "source-gallery"
    },
    "cache": {
      "fresh_seconds": 300,
      "negative_seconds": 30,
      "stale_seconds": 0,
      "require_checksum": true
    }
  }
}
```

The simple `<plugins>` feed can list one release per plugin ID.
Every URL must point inside the configured directory and identify a
JAR or ZIP. Supply its lowercase SHA-256 in a `sha256` attribute on
`<plugin>` or as the only query parameter of its URL. When both are
present they must match. Each item needs an `idea-version` range.
Use a different repository for each upstream. Other download hosts,
redirects, arbitrary queries, unpinned sources and the public JetBrains
Marketplace API are outside this profile.

A reviewed mirror initially returns 404 for the index. For a known
upstream plugin, use the approved source digest to request
`/jetbrains/mirror/plugins/ID/VERSION.jar?sha256=DIGEST` or its ZIP
equivalent. Append `&build=IC-241.3` if the release is listed only for
that build. This stages the verified distribution and returns 403
while review is pending. Inspect the cached file record and apply
the exact-digest decision. Only approved files appear in a reviewed
mirror. The upstream reader must also have access to them.

Default and build-specific feeds use separate cache entries. Cratectl
rewrites download URLs to the local gallery and checks the current
feed and local policy on download. The source digest, ID, version,
build range and any advertised name and required dependencies must
match the descriptor. A different digest for the same cached file
requires operator intervention. A failed catalog refresh blocks reads.
A transient archive failure can use a verified file within its configured
stale window only while the catalog is current. A source that requires
revalidation is checked on each request. Use `Cache-Control: no-cache`
to force a refresh.

An interrupted proxy can leave a retrieval lease until its deadline.
Requests that exhaust their wait can receive HTTP 503 with the code
`retrieval_in_progress`. Honor `Retry-After` before retrying. Keep retries
bounded. A subsequent request can share another reader's replacement
transfer. If you receive `source_configuration_changed`, refresh the
gallery before selecting the download again.

## Replication

A hosted gallery can supply an authenticated pull feed or push to
a read-only replica. Configure the standard repository replication
settings. Cratectl reopens each staged file under its SHA-256,
checks the ID and version in the descriptor and rebuilds the build
range at the destination. The replica advertises its own public URL.
Grant its gateway reader access separately. Source denial withdraws
the affected release after reconciliation. Until then the replica
serves its last local state under local policy.

## Limits

The upload limit is 64 MiB. The outer ZIP and inspected JARs share
8,192 entries and 128 MiB of expansion. A bundle admits up to 128
library JARs totaling 16 MiB. The main descriptor is limited to 128 KiB.
XML includes, indirect identity fields, prerelease strings and other
distribution layouts are unsupported. Discovery examines at most
10,000 stored versions across the selected members, including hidden
versions. Smaller configured native metadata limits apply. A limit error
returns 503 without a partial listing. Proxy feeds and their normalized
metadata are each limited to 4 MiB and 10,000 entries. Groups currently
accept hosted members only. Broader native IDE compatibility remains open.
