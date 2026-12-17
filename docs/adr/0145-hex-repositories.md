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
   - **Key lists and freshness.** Hex 2.8 verifies repo.hex.pm with
     Hex.pm's root keys. It reads the key lists `keys/intermediate` and
     `keys/signing`, and needs the signed `x-hex-freshness` header issued
     for each registry record. The proxy serves the key lists unchanged,
     within 64 KiB, and clients verify them with their root keys. It keeps
     each record's freshness header and relays it on 200 and 304 alike,
     after checking only its syntax. It treats the record as fresh no
     longer than five minutes before that header expires.
   - **mix configuration.** Hex 2.8 fetches the key lists without the
     repository's credentials. cratectl authenticates every read, so mix
     reaches a proxy of repo.hex.pm with that registry's published key
     pinned:

     ```bash
     mix hex.repo set hexpm --url URL --public-key hexpm.pem --auth-key TOKEN --no-oauth-exchange
     ```

     A hexpm repository with a public key of its own is verified with that
     key's RSA signatures and its origin, not with the key lists.
     `--no-oauth-exchange` is required. Hex otherwise sends the hexpm
     repository's key to hex.pm, to exchange it for an OAuth token.

6. **Groups.** A group's administrator publishes the group's own
   `public_key`, `names` and `versions`, built with `mix hex.registry build`
   over the members' tarballs and signed with the members' shared key. Each
   listed package must exist in a member, signed with that key, with the
   same releases. `packages/NAME` and tarballs come from the first member
   holding them, and are refused if signed with another key.

## Consequences

Teams host private Hex packages for stock mix with cratectl governance, and
the signing key stays with them. Publishing with `mix hex.publish` remains unsupported. A group cannot merge
registries signed by different keys.

The stock-client journeys run over TLS. Erlang refuses a self-signed leaf
even when it is trusted, so the harness serves a certificate for 127.0.0.1
issued by a local CA. mix trusts that CA through `HEX_CACERTS_PATH`, and
refuses the server without it.

Stock mix resolved jason from repo.hex.pm through a proxy. It used Hex.pm's
published key and checked RSA signatures and origin, and a denial stopped mix
until it was lifted. The proxy relayed repo.hex.pm's freshness header and key
lists. Hex 2.8's key-list verification through cratectl would need
unauthenticated reads of the key lists, which is an owner decision.
