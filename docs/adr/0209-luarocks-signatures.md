# 0209: LuaRocks rock signatures

Status: accepted. Local macOS ARM64 evidence with stock LuaRocks 3.13.0 and
GnuPG 2.5.24; Linux replay pending.

## Problem

`luarocks upload --sign` signs the rockspec and the source rock with
`gpg --armor --detach-sign`. It sends each signature in the same upload
form as its file, as `rockspec_sig` and `rock_sig`. `luarocks install
--verify` fetches `FILE.asc` beside each rock it installs, dependencies
included, and runs `gpg --verify`. It fails when the signature is missing
or does not verify.

cratectl ignored the signature fields (ADR 0088), so a verifying install
failed against every hosted, group, proxy or replica repository. A proxy
fetched only rockspecs and rocks (ADR 0106).

## Decision

1. **Binding.** cratectl stores a signature only when it is bound to the
   exact bytes it signs. It must be a detached OpenPGP signature:
   - armored or binary, at most 16 KiB;
   - a binary-document v4 signature, made with an RSA or Ed25519 key and
     a SHA-2 digest;
   - carrying two digest octets that match the digest of the file's bytes
     and the signature's hashed trailer.

   No key is consulted. The binding shows which bytes a signature names;
   whether it verifies is for the consuming client's own keyring.
   A signature over other bytes passes this check with probability 2^-16.
   It still fails the client's own verification.
   - The stored record names the signed file, its digest and the key ID the
     signature names.
2. **Publication.** An upload's signature is checked before anything is
   committed. The file and its signature commit in one journal mutation,
   and a signature that does not bind refuses the whole upload (422).
   - Files never change, and neither do signatures.
   - A file published unsigned can be signed later, once, by uploading the
     same bytes with a signature.
   - Uploading a different signature for a signed file conflicts (409).
3. **Serving.** `FILE.asc` is served only while `FILE` is served, from the
   same repository and with the bytes the signature binds.
   - Denying, deleting or retiring a file withdraws its signature.
   - Denying a signature withdraws only the signature, so verifying
     installs fail while plain installs continue.
   - Manifests never list signatures.
4. **Groups** serve a signature from the member that serves its file.
5. **Proxies** fill `FILE.asc` from the remote only after `FILE`, and bind
   it to the cached file's bytes.
   - A remote 404 is kept as a negative answer.
   - A signature that does not bind is refused as unverified and never
     cached.
   - A cached signature is never fetched again.
6. **Lifecycle.** Signatures replicate as ordinary entries, which replicas
   check by the same rules. Retention retires a version's signatures with
   its files, and releases carry each file's signature as evidence of that
   file (ADR 0172).

## Consequences

- `luarocks install --verify` works against hosted, group, proxy, replica
  and release-stage repositories with the publisher's key in the client's
  keyring.
- cratectl does not decide which keys a consumer trusts. A repository
  cannot yet require signed uploads or pin publisher keys, as Maven
  repositories can (ADR 0171).
- LuaRocks 3.13 fetches a rockspec's signature but ignores a failed
  rockspec verification. Installs from rocks verify the rock, which carries
  its rockspec.
- Evidence:
  - `TestLuaRocksSignaturesWithStockLuaRocksAndGPG` covers upload, all
    four read paths, the controls and retention.
  - `TestReleasesPromoteLuaRocksWithStockLuaRocks` covers promotion.
  - Against the parent commit, `luarocks upload --sign` succeeded but no
    signature was served (404).
