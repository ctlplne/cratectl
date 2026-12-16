# 0145: Hosted Hex repositories

Status: accepted. Local macOS ARM64 evidence with stock mix (Elixir 1.19.7,
Hex 2.8.0) in a container; no Linux replay yet.

## Problem

GOAL requires Hex (Elixir and Erlang) repositories for mix (FMT.HEX). Hex
registry files are signed by the repository's private key. GOAL 4.1 keeps
signing out of cratectl.

## Decision

1. **Customer-signed registry.** A hosted Hex repository serves the
   directory that stock `mix hex.registry build` writes and signs, under
   `/hex/REPO/`:
   - `public_key`;
   - `tarballs/NAME-VERSION.tar`;
   - `packages/NAME`, `versions` and `names`.

   cratectl never signs. mix verifies the registry with
   `--public-key` and authenticates with `--auth-key TOKEN`, which cratectl
   accepts as a bearer credential.
2. **Checks at publication.** Each file is published with PUT:
   - `public_key` (administrators only) must be a PEM RSA key of at least
     2048 bits;
   - a tarball must be a version 3 `mix hex.build` tarball whose metadata
     names the path's package and version;
   - a signed file must verify with the current `public_key`, as RSA PKCS#1
     v1.5 SHA-512 over its gzip-compressed protobuf payload.

   A package resource may name only stored tarballs whose SHA-256 equals
   its outer checksums. `versions` and `names` may list only stored
   packages, from the same registry, with the same releases.
3. **Checks when serving.** Signed files are served only while the key they
   were verified with is the repository's current `public_key`. After a key
   rotation, they are refused until the registry is rebuilt and republished.
4. **Replication.** A replica re-derives each file's metadata. Signed files
   keep the source's key binding, because entries arrive in path order
   before `public_key`. The replica serves them only once it holds that key,
   and mix verifies the signatures.

5. **Proxy.** A Hex proxy names its upstream (for example
   `https://repo.hex.pm/`) and that registry's `hex_public_key`. Upstream
   `names`, `versions` and `packages/NAME` are cached unchanged, admitted
   only when they verify with that key. A tarball is admitted only with the
   outer checksum that the verified `packages/NAME` lists for its version.
   The proxy's `public_key` is the configured key, so mix verifies the same
   signatures.

6. **Groups.** A group's administrator publishes the group's own
   `public_key`, `names` and `versions`, built with `mix hex.registry build`
   over the members' tarballs and signed with the members' shared key. Each
   listed package must exist in a member, signed with that key, with the
   same releases. `packages/NAME` and tarballs come from the first member
   holding them, and are refused if signed with another key.

## Consequences

Teams host private Hex packages for stock mix with cratectl governance, and
the signing key stays with them. Publishing with `mix hex.publish` remains unsupported. A group cannot merge
registries signed by different keys. The stock-client evidence ran over HTTP, because Erlang's
TLS refuses the test harness's self-signed leaf certificate.
