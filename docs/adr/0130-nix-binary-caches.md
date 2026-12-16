# 0130: Nix binary caches

Status: accepted. Local macOS ARM64 evidence with stock Nix 2.32.4 in a
container; no Linux replay yet.

## Problem

GOAL section 5 requires Nix binary caches (FMT.NIX.*). Nix substitutes a
store path from a `.narinfo` that its publisher signed, and a NAR file whose
name encodes the SHA-256 of its bytes. cratectl never signs.

## Decision

1. **Uploads.** Stock `nix copy --to 'https://REGISTRY/nix/CACHE?secret-key=KEY'`
   uploads with netrc credentials. A NAR (`nar/FILEHASH.nar[.EXT]`) is
   admitted only when its bytes have the SHA-256 that its name encodes. A
   `.narinfo` is admitted only when it is well formed, names its own store
   path hash, carries at least one signature, and names a NAR that the cache
   already holds with that SHA-256 and size.
2. **Serving.** `nix-cache-info` is fixed. A `.narinfo` is served only while
   both it and its NAR are consumable. A denied, unreviewed or retired
   object answers 404, so Nix asks its next substituter. Nix verifies
   signatures against its own `trusted-public-keys`.
3. **Groups and replicas.** A group serves each `.narinfo` from the first
   member that holds it with its NAR consumable, and serves NARs from that
   member. Replicas re-check every object.
4. **Proxies.** A proxy serves upstream `.narinfo` files unchanged under its
   cache policy, so Nix verifies the publisher's signatures. A NAR is
   admitted only with the SHA-256 its name encodes. Denials and review apply
   at download.
5. **Search.** Cache objects are named by hash, so tenant search does not
   find store paths by name yet.

## Consequences

Nix substitutes signed closures from hosted, group, replica and proxy
caches. Searching store paths by name remains future work.
