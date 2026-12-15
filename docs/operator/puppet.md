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
are immutable. Install with a reader token:

```sh
puppet module install acme-motd \
  --module_repository https://cratectl.example.test/puppet/forge \
  --forge_authorization "Bearer $(cat /private/reader.token)"
```

Dependencies resolve from the same repository. Denied, unreviewed or deleted
releases are not offered.

## Groups and replicas

A `group` serves several hosted repositories under one `--module_repository`
(ADR 0116); each module comes whole from the member that owns it. Hosted
Puppet repositories can be replicated (ADR 0109); replicas re-inspect every
release. Search releases through `GET /api/v1/repositories/{repo}/artifacts?q=`.
