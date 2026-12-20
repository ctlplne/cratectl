# Puppet module repositories

A hosted `puppet` repository serves the Forge v3 subset that
`puppet module install` uses (ADR 0115):

```json
{"name": "forge", "format": "puppet", "mode": "hosted", "access": "tenant"}
```

Publish a release archive (a gzip tar with one top-level directory holding
`metadata.json`) with a writer token from a private file:

```sh
curl --fail --header @/private/writer.header --upload-file acme-motd-1.2.0.tar.gz \
  https://cratectl.example.test/puppet/forge/v3/files/acme-motd-1.2.0.tar.gz
```

The file name must match `metadata.json`'s `name` and `version`; releases
are immutable. The Forge API's own publication form also works, taking the
module and version from `metadata.json`:

```sh
curl --fail --header @/private/writer.header --form file=@acme-motd-1.2.0.tar.gz \
  https://cratectl.example.test/puppet/forge/v3/releases
```

It answers `201` with the release's `uri`, `slug` and `file_uri`, and `409`
for a version already published. Install with a reader token:

```sh
puppet module install acme-motd \
  --module_repository https://cratectl.example.test/puppet/forge \
  --forge_authorization "Bearer $(cat /private/reader.token)"
```

Dependencies resolve from the same repository. Denied, unreviewed or deleted
releases are not offered.

## Groups and replicas

A `group` serves several hosted and proxy repositories under one
`--module_repository` (ADR 0116); each module comes whole from the member
that owns it. Hosted members own modules first, so a proxy member answers
only for modules no hosted member holds, and a public module never replaces
a private one of the same name. Pin modules to a member with
`namespace_owners` keys `OWNER/` or `OWNER/NAME/`. Hosted
Puppet repositories can be replicated (ADR 0109); replicas re-inspect every
release. Search releases through `GET /api/v1/repositories/{repo}/artifacts?q=`,
or a hosted repository's modules through the Forge's own search,
`GET /puppet/{repo}/v3/modules?query=`, which lists each module with its
newest consumable release; `GET /puppet/{repo}/v3/modules/OWNER-NAME`
answers one module.

## Proxies

A `proxy` serves another Forge read-only (ADR 0117). Point its upstream at
the Forge's repository URL with a reader credential; releases are listed with
SHA-256 pinned locators in the proxy, and each archive's bytes and
`metadata.json` must match the admitted release. Set `allow_no_store` when the
upstream marks responses `no-store`, as cratectl's hosted repositories do.

The public Forge needs no credential or download source; its archives are
served from the API host:

```json
{"name": "forge", "format": "puppet", "mode": "proxy",
 "settings": {"upstream": {"url": "https://forgeapi.puppet.com/", "networks": ["0.0.0.0/0", "::/0"]},
              "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

Clients use `puppet module install OWNER-NAME --module_repository
https://cratectl.example.test/puppet/forge`. The proxy pages release listings
with its own `limit` and `offset`, 100 releases a page.
