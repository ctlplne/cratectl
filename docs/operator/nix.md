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

## Retention

A hosted cache's retention policy (`keep_last`, `min_age_seconds`) treats
each store path as a version of the package its name gives, split as Nix
splits it at the first dash a digit follows. For example,
`/nix/store/…-cratectl-app-1.0` is version 1.0 of `cratectl-app` (ADR 0214).

- Retention retires a path's `.narinfo`; its NAR stays stored.
- A path that another live path references is never retired, so every kept
  path's closure still substitutes. A path only an older path needs is
  retired by a later run.
- Narinfos record their references from this release on. While a cache holds
  an older narinfo without them, retention retires nothing.

## Proxy

A proxy cache names an upstream cache in `settings.upstream`, for example `https://cache.nixos.org/`. Trust the upstream's signing key in `trusted-public-keys`.
