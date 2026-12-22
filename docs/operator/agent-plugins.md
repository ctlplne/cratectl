# Private Agent Plugins marketplaces

Use `agent-plugins` to store plugin ZIPs and publish a reviewable catalog.
Cratectl reads descriptors and stores the original bytes. It never runs
the commands, hooks or skills in a plugin. The
[JFrog repository layout](https://docs.jfrog.com/artifactory/docs/agent-plugins-repositories)
and [JF CLI commands](https://docs.jfrog.com/artifactory/docs/jf-agent-plugins)
define the client profile used here.

## Create a reviewed repository

In the console choose **Create repository** and select **Agent Plugins
(ZIP marketplace)**. Or send this body to `POST /api/v1/repositories`
with an administrator credential and a new `Idempotency-Key`.

```json
{"name":"plugins","format":"agent-plugins","mode":"hosted","access":"restricted","require_review":true}
```

The discovery API reserves the repository name `api`. Configure
`cratectld serve --public-url` with the public HTTPS origin. Use a
trusted CA and keep credentials out of URLs. Grant a publisher read
and write on this repository. Grant consumers only read. Configure
[JF CLI](https://docs.jfrog.com/integrations/docs/download-and-install-the-jfrog-cli)
with separate profiles in the respective users' private homes. Each
user supplies their own token file through standard input.

```sh
jf config add plugins-write --url=https://registry.example --interactive=false --disable-token-refresh --access-token-stdin < /private/path/writer.token
jf config add plugins-read --url=https://registry.example --interactive=false --disable-token-refresh --access-token-stdin < /private/path/reader.token
```

## Publish and review

A ZIP can contain a standard root `plugin.json`, a harness descriptor
in `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json` or
`.cursor-plugin/plugin.json`, or a combination. Put the descriptors
at the indicated paths without a wrapping directory. For a minimal
documentation fixture put the following in `notes/.claude-plugin/plugin.json`
alongside a `notes/README.md`.

```json
{"name":"notes","version":"1.10.0","description":"Team notes","author":{"name":"Docs"}}
```

```sh
jf agent plugins publish ./notes --repo=plugins --version=1.10.0 --server-id=plugins-write
```

Use a working copy because the CLI can write the resolved version to
the manifests. For a prebuilt ZIP, use authenticated PUT at
`/artifactory/plugins/notes/1.10.0/notes-1.10.0.zip`. The optional
`X-Checksum-Sha256` must match the bytes. Reuse an `Idempotency-Key`
only to replay the same operation. A different ZIP at this path
requires a new version.

The root descriptor follows the
[Agent Plugins 1.0.0 schema](https://agent-plugins.org/schemas/1.0.0/plugin.schema.json),
including its exact `$schema` identifier. Every descriptor must match
the path name and any supplied version. Choose 1–64 lowercase ASCII
letters, digits, dots and hyphens, starting and ending with a letter
or digit. Avoid doubled dots and doubled hyphens. Use three-part
SemVer without a leading v, up to 80 bytes. The ZIP limits are 128 MiB
compressed, 512 MiB expanded, 16,384 entries and 8 MiB for the central
directory. Each descriptor is limited to 512 KiB. The display description
and author name allow 4,096 and 256 bytes. Refused descriptors, ambiguous
paths and invalid archives return 400. Reduce oversized uploads on 413.

Open the repository in the console, inspect the path, SHA-256 digest
and evidence, then allow or deny the exact digest. A manual decision
records the operator's judgment. Missing scan or signing evidence stays
missing. Review hides pending versions from discovery and blocks their
download. To withdraw an approved release, deny its digest. An older
eligible version can then become the latest visible one.

## Discover and download

```sh
jf rt dl "plugins/marketplace.json" ./ --flat=true --fail-no-op --server-id=plugins-read
jf rt dl "plugins/notes/1.10.0/notes-1.10.0.zip" ./ --flat=true --fail-no-op --server-id=plugins-read
shasum -a 256 notes-1.10.0.zip
```

Read the ZIP path and `sha256` from the chosen entry's `source.url`
and compare the downloaded file's digest before use. An authenticated
GET of that complete URL checks the pin at the registry. A stale pin
returns 409. Refresh the marketplace and review the new digest.

The unified `marketplace.json` selects the highest visible semantic
version for each name. Equal precedence uses the lexically greater
version string. The `claude-`, `codex-`, `cursor-` and `vscode-`
prefixed marketplaces independently select matching releases. Standard
descriptors contribute to Cursor and VS Code. A native Cursor descriptor
takes priority for Cursor. Read the index at
`/artifactory/plugins/claude-marketplace.json` or the matching
`/artifactory/api/agentplugins/plugins/claude-marketplace.json` alias.
Use `/artifactory/api/storage/plugins/notes` for all visible versions.
A catalog over the configured metadata or row budget fails as a whole.
On 503 check the public origin and repository size.

For an ordered group, configure hosted members of this format and give
readers access to every member and the group. The first member holding
a name owns every version even if a record is hidden. A namespace owner
such as `"notes/":"plugins"` selects a specific member. Replicas rebuild
metadata from the verified ZIP and reject direct publication. Search by
`format=agent-plugins&package=notes&version=1.10.0` at `/api/v1/search`.

## Client limits

The authenticated system version endpoint identifies cratectl. The
lookup endpoint handles only the single-file projections used for these
downloads and digest checks. General AQL and the JFrog OneModel
evidence service are outside the implemented protocol. JF CLI 2.121.0
in CI mode refuses installation of this unsigned fixture after download.
Keep that check enabled. Use the download commands for inspection.
Successful signed installation, updates, native agent registration and
remote proxy operation still need qualification.
