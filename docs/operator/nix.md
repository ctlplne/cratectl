# Nix binary caches

Hosted, group and proxy caches serve Nix substitution (ADR 0130).
A group's members must be hosted repositories; a proxy is refused as a member.

## Upload

Put writer credentials in a private netrc file (`machine REGISTRY login token password WRITER_TOKEN`), and set `netrc-file` in nix.conf. Then:

```bash
nix copy --to 'https://REGISTRY/nix/CACHE?secret-key=/private/path/signing.sec&compression=xz' /nix/store/...
```

Unsigned `.narinfo` uploads are refused.

## Substitute

```text
netrc-file = /private/path/netrc
substituters = https://REGISTRY/nix/CACHE
trusted-public-keys = your-key-name:PUBLIC-KEY
```

Denied, unreviewed and retired paths answer 404, so Nix tries its next substituter.

## Proxy

A proxy cache names an upstream cache in `settings.upstream`, for example `https://cache.nixos.org/`. Trust the upstream's signing key in `trusted-public-keys`.
