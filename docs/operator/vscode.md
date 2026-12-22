# Private VS Code extension galleries

Use the `ai-editor-extensions` format for universal VSIX packages. Publish
to a hosted repository and read from that repository or a group. The
gallery serves the [VS Code extension query and download protocol](https://github.com/microsoft/vscode/blob/main/src/vs/platform/extensionManagement/common/extensionGalleryService.ts).
VSCodium 1.143.17232 on Apple Silicon installed and updated two inert
snippet extensions through an authenticated gateway. Microsoft VS Code,
Cursor, Kiro and Devin still need their own qualification.

## Configure a private feed

In the console choose **Create repository**, or submit this body to
`POST /api/v1/repositories` with an administrator credential and a fresh
`Idempotency-Key`.

```json
{"name":"team","format":"ai-editor-extensions","mode":"hosted","access":"restricted","require_review":true}
```

Grant a separate publisher read and write access to the hosted
repository. Configure the public HTTPS origin with
`cratectld serve --public-url`. The origin must route both the gallery
and its asset URLs through the [authenticated gateway](../adr/0233-private-galleries-and-package-formats.md).

- Authenticate each caller and check access to this specific gallery.
  Strip incoming registry credentials. Forward the request over HTTPS
  with a scoped tenant reader credential. Record the caller at the gateway.
- Under `/vscode/team/`, allow POST only to
  `_apis/public/gallery/extensionquery`. Allow GET and HEAD on
  `_apis/public/gallery/{publisher}/{name}/latest` and on the advertised
  asset paths. Keep publication and management separate.
- Preserve conditional, range and private cache headers. Forward the
  download query unchanged. The editor can send `redirect=true` and
  `install=true` or `update=true`. The server returns the pinned bytes
  directly. Do not cache across identities or put credentials in URLs.
- Grant a group reader access to the group and each member. Use hosted
  members in priority order. The first member holding a publisher.name
  owns all versions, even when a version is hidden. To pin a member set
  `settings.namespace_owners` to a mapping such as
  `{"cratectl.helpers/":"team"}`. A changed digest invalidates old links.

## Publish a version

Use a prebuilt universal VSIX with the standard
[extension manifest](https://code.visualstudio.com/api/references/extension-manifest)
and [VSIX metadata](https://github.com/microsoft/vscode-vsce/blob/main/src/package.ts).
Use a lowercase publisher.name in the URL. Supply three numeric version
components with up to nine digits each and no redundant leading zeros.
Cratectl checks the identity, target, engine, dependency and pack
declarations without executing extension code. Publish dependencies
separately and review each digest.

```sh
curl --fail --header @/private/path/writer.header \
  --header 'Idempotency-Key: team-helpers-1.10.0' \
  --upload-file helpers.vsix \
  https://registry.example/vscode/team/extensions/cratectl.helpers/1.10.0.vsix
```

Use a private header file containing the writer's Authorization header.
A successful request returns 201 and `X-Checksum-Sha256`. Retry unchanged
bytes with the same key. Replacing the bytes returns 409. Use the console
to inspect and allow the exact digest before installation. Manual
approval makes no claim about scan results. Search in the management API
with `/api/v1/search?format=ai-editor-extensions&package=cratectl.helpers&version=1.10.0`.

## Install and update

Configure a dedicated client profile with access to the gateway and its
TLS trust chain. Follow the [VSCodium gallery settings](https://github.com/VSCodium/vscodium/blob/master/docs/extensions.md)
for your distribution. Keep registry tokens out of editor settings.
The test fixture uses an isolated, disposable profile with a separate
gateway credential. Never put a shared registry credential into a global
[proxy setting](https://code.visualstudio.com/docs/setup/network).

```sh
export VSCODE_GALLERY_SERVICE_URL=https://gallery.example/vscode/team/_apis/public/gallery
export VSCODE_GALLERY_LATEST_URL_TEMPLATE="$VSCODE_GALLERY_SERVICE_URL/{publisher}/{name}/latest"
codium --install-extension cratectl.helpers --force
codium --list-extensions --show-versions
```

After reviewing a newer release, run `codium --update-extensions` in the
same profile. This checks all installed extensions in that profile.
Revoking access stops subsequent reads. It cannot remove installed copies.

## Proxy a private VSIX gallery

Use a dedicated source reader with access only to the upstream repository.
Configure its credential reference for the exact gallery directory. Choose
the directory immediately above `_apis/` and `assets/`. Limit the network
list to approved addresses. This example uses a documentation network.

```json
{
  "name": "mirror",
  "format": "ai-editor-extensions",
  "mode": "proxy",
  "access": "restricted",
  "require_review": true,
  "settings": {
    "upstream": {
      "url": "https://source.example/vscode/team/",
      "networks": ["192.0.2.0/24"],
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

Point the gateway at the local `mirror` repository. Give the gateway a
separate local reader grant. Client search terms and caller credentials
stay local. The proxy requests the complete source inventory with
`POST _apis/public/gallery/extensionquery`, 200 extensions per page.
Each page must use the same count and ascending extension ID order.
Each ID must list versions from highest to lowest. The aggregate input
and stored catalog each have a 4 MiB ceiling. Up to 10,000 versions
are supported, subject to the configured limits.

This profile uses the cratectl gallery schema. The archive and package
manifest must have matching SHA-256 pins in their asset roots under
the configured HTTPS directory. Redirects, alternate origins and
arbitrary asset queries are refused. A file request fetches the VSIX,
checks the digest, identity, engine, dependencies, pack and prerelease
flag, then serves either the archive or its embedded package manifest.

### Approve a mirrored extension

A reviewed mirror initially shows an empty catalog. Use a trusted source
listing to find the extension ID, version and archive digest. Request
each known pin through the mirror with a scoped local reader. For example,
set `SHA256` to the lowercase source digest and run

```sh
curl --silent --show-error --output /dev/null --write-out '%{http_code}\n' \
  --header @/private/path/reader.header \
  "https://registry.example/vscode/mirror/assets/cratectl.helpers/1.10.0/${SHA256}/Microsoft.VisualStudio.Services.VSIXPackage"
```

HTTP 403 is expected while review is pending. Check that the mirror
shows the correct digest at `extensions/cratectl.helpers/1.10.0.vsix`
before approving it in the console. A 403 alone cannot prove the
file was staged. Review dependencies separately. The extension appears
after approval. Denial blocks both assets.

Use `Cache-Control: no-cache` to request a refresh. Origin cache controls
can shorten the local freshness window. If a catalog refresh fails, the
proxy cannot serve a cached file under the expired listing. A transient
archive outage may use verified bytes only within an allowed stale
window and under a current catalog. A changed catalog during transfer
can return `source_configuration_changed`. Refresh discovery and retry.
Replacing bytes at a cached version requires operator intervention.

## Compatibility limits

The gallery supports one [filter](https://github.com/microsoft/vscode/blob/main/src/vs/platform/extensionManagement/common/extensionGalleryManifestService.ts)
with up to 128 criteria, 200 results per page and 128 KiB per query.
It advertises only the original package manifest and VSIX. The archive
limit is 128 MiB compressed, 512 MiB expanded and 16,384 entries.
Each of the three required descriptors is limited to 512 KiB. Platform
variants, Marketplace publishing, Marketplace signature assets, interactive
browsing and public upstream mirroring remain outside this tested profile.
