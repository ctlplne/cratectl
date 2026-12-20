# LuaRocks repositories

A hosted repository with `format: luarocks` serves Lua rocks to stock
`luarocks` at `/luarocks/REPOSITORY`. Groups of hosted repositories and
proxies of a remote LuaRocks server are served the same way.

```json
{"name": "rocks", "format": "luarocks", "mode": "hosted", "require_review": false}
```

## Certificates

luarocks checks no server certificate until `check_certificates` is on.
Turn it on in your user configuration before sending any token:

```bash
CONFIG=$(luarocks config config_files.user.file)
mkdir -p "$(dirname "$CONFIG")" && echo 'check_certificates = true' >> "$CONFIG"
```

Recent LuaRocks can also set it with `luarocks config check_certificates
true`. LuaRocks 3.8, which Ubuntu 24.04 ships, cannot: on Lua 5.1 it saves
the setting, then fails printing it and exits with status 99, and for a user
without a `~/.luarocks` directory it cannot create the file.

The downloader luarocks runs, curl or wget, must also trust the operator's
CA. For curl, set `CURL_CA_BUNDLE` when the CA is not in the system store.

`luarocks upload` checks no certificate even then. With LuaSec it skips the
check, and with LuaSocket but no LuaSec it sends the request, API key
included, over plain HTTP. Only without LuaSocket does it run curl under the
setting. Use `luarocks upload` only on a trusted network; elsewhere, publish
with curl as shown below.

## Publish

On a trusted network, upload a rockspec with a writer token as the API key.
The client packs and sends the source rock for the same version:

```bash
luarocks upload words-1.0-1.rockspec --server=https://cratectl.example.test/luarocks/rocks --temp-key="$CRATECTL_WRITER_TOKEN"
```

Use `--temp-key` so the key is not saved to the client's upload
configuration. Add `--sign` to sign the rockspec and the source rock with
your default gpg key; see Signatures.

Elsewhere, pack the source rock, then send the rockspec and the rock with
curl, which checks the certificate. The rock goes under the version ID that
cratectl returns for the rockspec. curl reads each URL, key included, from
standard input, so the key stays out of process listings:

```bash
luarocks pack words-1.0-1.rockspec
API="https://cratectl.example.test/luarocks/rocks/api/1/$(cat /private/path/writer.token)"
ID=$(printf 'url = "%s/upload"\n' "$API" | curl --fail --silent --show-error --config - --form rockspec_file=@words-1.0-1.rockspec | jq -er .version.id)
printf 'url = "%s/upload_rock/%s"\n' "$API" "$ID" | curl --fail --silent --show-error --config - --form rock_file=@words-1.0-1.src.rock
```

luarocks uploads only source rocks. Upload a binary rock that `luarocks
pack` built (`NAME-VERSION.ARCH.rock`, for example
`hello-1.0-1.linux-x86_64.rock` or a pure-Lua `.all.rock`) to the same API
after the rockspec, under the same version ID and keeping its file name:

```bash
printf 'url = "%s/upload_rock/%s"\n' "$API" "$ID" | curl --fail --silent --show-error --config - --form rock_file=@hello-1.0-1.linux-x86_64.rock
```

luarocks then installs that binary rock on matching platforms instead of
building from the source rock.

## Signatures

`luarocks upload --sign` sends a detached gpg signature with each file, and
`luarocks install --verify` checks the signature of every rock it installs
against the client's own keyring:

```bash
luarocks upload --sign words-1.0-1.rockspec --server=https://cratectl.example.test/luarocks/rocks --temp-key="$CRATECTL_WRITER_TOKEN"
gpg --import publisher.asc
luarocks install --verify greeter --only-server="https://rocks:$CRATECTL_READER_TOKEN@cratectl.example.test/luarocks/rocks"
```

With curl, add the signature as `rockspec_sig` or `rock_sig` beside the
file it signs, for example `--form rock_sig=@words-1.0-1.src.rock.asc`.

- cratectl keeps a signature at its file's path with `.asc` appended. It
  must be an armored or binary detached OpenPGP signature of at most
  16 KiB, made with an RSA or Ed25519 key and a SHA-2 digest, over exactly
  the file's bytes. A signature over other bytes refuses the whole upload
  (`422`), so neither file nor signature is published.
- cratectl does not check who signed. The consuming client's keyring
  decides that.
- A file published unsigned can be signed later by uploading the same
  bytes with a signature. A signature never changes: a different one for a
  signed file is refused (`409`).
- A signature is served only while its file is. Denying, deleting or
  retiring a file withdraws its signature too. Denying only
  `NAME-VERSION.src.rock.asc` makes `--verify` installs fail and leaves
  plain installs working.
- Groups serve a signature from the member that serves its file. Proxies
  fetch it from the remote after the file and keep it only when it names the
  cached bytes. Replicas, retention and releases carry signatures with
  their files.

## Install and search

Readers pass the repository with a token in the URL:

```bash
luarocks install greeter --only-server="https://rocks:$CRATECTL_READER_TOKEN@cratectl.example.test/luarocks/rocks"
```

Keep that URL in private configuration on trusted machines only, and turn
on certificate checks first (see Certificates).

## Behaviour

- cratectl never runs rockspecs. `package` and `version` must each be
  assigned once at the top level from constants it can read without
  running Lua: literals, locals assigned once from constants, `..` and
  `format` with `%s` or `%d`. A rockspec whose identity depends on anything
  else (calls, reassignment, escapes, `goto`, a redefined `string`) is
  refused.
- A source rock must contain, at its root, exactly the rockspec published for
  its version.
- Published files never change. Uploading identical bytes again succeeds;
  different bytes for an existing version are refused, even with
  `luarocks upload --force`. Increment the revision instead.
- The manifest lists a version only while both its rockspec and source rock
  are consumable. Deny either file to withdraw the version.
- Approve, deny, delete and restore files with the usual decision and
  lifecycle APIs. Their paths are `NAME-VERSION.rockspec`,
  `NAME-VERSION.src.rock` and `NAME-VERSION.ARCH.rock`, each with `.asc`
  appended for its signature.
- A binary rock must carry the published rockspec of its version. Denying it
  withdraws only that arch; clients then build from the source rock.

## Group repositories

A repository with `mode: group` gives `luarocks` one server URL over ordered
LuaRocks repositories:

```json
{"name": "rocks-all", "format": "luarocks", "mode": "group",
 "settings": {"members": ["rocks-team", "rocks-shared"],
              "namespace_owners": {"words/": "rocks-shared"}}}
```

Each rock name belongs to one member:
- its explicit owner, keyed by the exact lowercase name and a slash; or
- the first member that holds any rockspec or source rock of that name, in
  any state.

The group's manifest lists, and the group serves, that rock's versions only
from its owner. A lower member's newer version of an owned rock is never
offered. If the owner's file is denied, deleted or unreviewed, the version
disappears from the group instead of coming from another member.

Readers need access to the group and to the owning member. Review on the
group or on the owner applies. Uploading to a group answers `405`; upload to
a hosted member. See ADR 0105.

Members may also be proxies. A proxy member serves only rock names that no
hosted member holds, whatever the order, so a public server cannot shadow a
private rock; a name pinned to a hosted member with `namespace_owners` never
comes from a proxy. The group's manifest lists the proxy's versions of such
names, and under review only those allowed in the proxy.

## Proxy a remote LuaRocks server

A repository with `mode: proxy` serves a remote LuaRocks server's rocks from
a durable cache. It is read-only.

```json
{"name": "rocks-remote", "format": "luarocks", "mode": "proxy",
 "settings": {"upstream": {"url": "https://rocks.example.test/",
                           "networks": ["203.0.113.0/24"]}}}
```

For luarocks.org, use `{"url": "https://luarocks.org/", "networks":
["0.0.0.0/0", "::/0"]}`. Its manifest is about 4.7 MB, so the blob store's
object limit must admit it.

- The upstream URL is the remote root that serves `manifest`. cratectl
  reads that Lua manifest without running it; a manifest that computes
  anything is refused.
- A rockspec is cached only when it declares the package and version its
  file name gives, read as constants as above. A source rock is cached only
  when it carries exactly the cached rockspec of its version. Versions whose
  rockspecs compute their identity in other ways are refused and withdrawn
  from the proxy's manifest.
- Binary rocks the remote lists for a version are proxied and verified as
  source rocks are.
- A file's signature, `FILE.asc`, is fetched after the file. It is kept
  only when it names the cached file's bytes, and never fetched again. A
  remote without one answers `404`, so `luarocks install --verify` fails as
  it would against the remote.
- LuaRocks servers publish no checksums, so the first bytes that verify are
  kept and never fetched again. Use review on the proxy to approve rocks
  before anyone installs them.
- A version is withdrawn from the manifest while either file is denied,
  deleted, failed to fill recently, or never verified.
- With the remote down, the manifest lists only versions whose files are
  cached, and those install as usual.
- Uploads to a proxy answer `405`. A proxy may be a group member.

See ADR 0106.
