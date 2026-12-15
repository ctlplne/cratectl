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
another registry such as the Bazel Central Registry. Proxies, yanking,
patches and overlays are not implemented yet.

## Groups

A `group` serves several hosted registries under one `--registry` URL
(ADR 0113):

```json
{"name": "bzl-group", "format": "bazel", "mode": "group",
 "settings": {"members": ["bzl-a", "bzl-b"]}}
```

Each module comes whole from the member that owns its name: its namespace
owner, or else the first member holding any archive of it. A denied or
deleted version never falls through to another member. Publish to a member.
