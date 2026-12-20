# Bazel module registries

A hosted `bazel` repository is a Bzlmod registry (ADR 0112). Create one:

```json
{"name": "bzl", "format": "bazel", "mode": "hosted", "access": "tenant"}
```

## Publish

Upload a version's source archive: a gzip tar with one top-level directory
whose `MODULE.bazel` declares `module(name = "NAME", version = "VERSION")`
with string literals that match the path. Use a writer token from a private
file:

```sh
curl --fail --header @/private/writer.header --upload-file greet-1.0.0.tar.gz \
  https://cratectl.example.test/bazel/bzl/archives/greet/1.0.0/greet-1.0.0.tar.gz
```

cratectl stores the archive and serves its own `MODULE.bazel`,
`source.json` (this repository's archive URL, `sha256-` integrity and the
archive's top-level directory as `strip_prefix`) and `metadata.json`. A
version is immutable; denying or deleting its archive removes it from the
registry.

## Patches

A version may carry patches, as the Bazel Central Registry's modules do
(ADR 0211). Upload each patch before the version's archive, then publish
the archive with the `patch_strip` the patches need:

```sh
curl --fail --header @/private/writer.header --upload-file 0001-fix.patch \
  https://cratectl.example.test/bazel/bzl/modules/greet/1.0.0/patches/0001-fix.patch
curl --fail --header @/private/writer.header --upload-file greet-1.0.0.tar.gz \
  'https://cratectl.example.test/bazel/bzl/archives/greet/1.0.0/greet-1.0.0.tar.gz?patch_strip=1'
```

- A patch is a unified diff of at most 1 MiB that leaves `MODULE.bazel`
  alone. A version holds at most 64.
- Publishing the archive seals the version's patches: `source.json` lists
  each with its `sha256-` integrity, and Bazel applies them in name order.
  A later patch for the version is refused (`409`); publish a new version.
- While any sealed patch is denied, deleted or unreviewed, the version's
  `source.json` is withheld and builds that need it fail. Approve, deny,
  delete and restore patches with the usual APIs, at
  `modules/NAME/VERSION/patches/FILE`.

## Consume

Bazel authenticates registry and archive downloads through a credential
helper. Keep the reader token in a private file and print it as a header:

```sh
#!/bin/sh
cat >/dev/null
printf '{"headers":{"Authorization":["Bearer %s"]}}' "$(cat /private/reader.token)"
```

```sh
bazel build //... \
  --registry=https://cratectl.example.test/bazel/bzl/ \
  --registry=https://bcr.bazel.build/ \
  --credential_helper=cratectl.example.test=/private/credential-helper
```

List this registry first. Bazel's own module dependencies still come from
another registry such as the Bazel Central Registry. Hosted registries do not
support overlays yet.

## Yanking a version

A repository writer yanks a version by setting the `bazel.yanked` property,
with the reason as its value, on the version's source archive:

```sh
cratectl --method PUT --path /api/v1/repositories/bzl/properties --idempotency-key yank-greet-1.0.0 \
  --body-file yank.json   # {"path": "archives/greet/1.0.0/greet-1.0.0.tar.gz", "properties": {"bazel.yanked": "Known bad greeting"}}
```

The registry's `metadata.json` then lists the version under
`yanked_versions`. Bazel refuses it unless a build passes
`--allow_yanked_versions=greet@1.0.0`. Replacing the properties without the
key lifts the yank.

## Groups

A `group` serves several registries under one `--registry` URL
(ADR 0113):

```json
{"name": "bzl-group", "format": "bazel", "mode": "group",
 "settings": {"members": ["bzl-a", "bzl-b"]}}
```

Each module comes whole from the member that owns its name: its namespace
owner, or else the first member holding any archive of it. A denied or
deleted version never falls through to another member. Publish to a member.

Members may also be proxies. A proxy member serves only modules that no
hosted member holds, whatever the order, so a public registry cannot shadow
a private module. Its modules are served through the group, with
`source.json` naming the group's locators. A module pinned to a hosted
member with a namespace owner such as `{"archives/rules_x/": "bzl-a"}` never
comes from a proxy.

## Proxies

A `proxy` serves another registry read-only (ADR 0114):

```json
{"name": "bzl-proxy", "format": "bazel", "mode": "proxy",
 "settings": {"upstream": {"url": "https://registry.example.test/bazel/bzl/", "credential_ref": "registry-reader"},
              "download_sources": [{"url": "https://archives.example.test/"}],
              "cache": {"fresh_seconds": 300, "stale_seconds": 86400, "negative_seconds": 60}}}
```

The proxy validates each registry file before caching it and rewrites
`source.json` to its own archive locator pinned by SHA-256. Archive, patch and
overlay bytes must match their integrity. Archives hosted outside the upstream
need a matching download source. An archive URL may redirect, as GitHub
release downloads do, to another configured download source; a redirect to a
signed URL with a query is followed only to a source with
`"allow_signed_query": true`, and each hop carries only that source's own
credential. Only `sha256-` integrities and archive sources are accepted.

To proxy the public Bazel Central Registry, whose archives are GitHub release
downloads and source archives:

```json
{"name": "bcr", "format": "bazel", "mode": "proxy",
 "settings": {"upstream": {"url": "https://bcr.bazel.build/", "networks": ["0.0.0.0/0", "::/0"]},
              "download_sources": [
                {"url": "https://github.com/", "networks": ["0.0.0.0/0", "::/0"]},
                {"url": "https://codeload.github.com/", "networks": ["0.0.0.0/0", "::/0"]},
                {"url": "https://release-assets.githubusercontent.com/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true},
                {"url": "https://objects.githubusercontent.com/", "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}],
              "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

A module whose archive lives on another host needs that host as a download
source too; its fill fails with `upstream_authority_failure` until then. Bazel keeps verified archives in its repository cache,
so a denial reaches a client only when that cache lacks the archive.
