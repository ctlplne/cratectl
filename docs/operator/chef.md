# Chef cookbook repositories

A hosted `chef` repository serves the Supermarket subset Berkshelf reads
(ADR 0118):

```json
{"name": "supermarket", "format": "chef", "mode": "hosted", "access": "tenant"}
```

Publish a cookbook archive (a gzip tar with one top-level directory holding
`metadata.json`; `metadata.rb` alone is refused because cratectl never
evaluates Ruby) with a writer token:

```sh
curl --fail --header @/private/writer.header --upload-file app-1.2.0.tar.gz \
  https://cratectl.example.test/chef/supermarket/cookbooks/app/1.2.0/app-1.2.0.tar.gz
```

Name the repository as a Berksfile source, taking a reader token from the
environment:

```ruby
source "https://token:#{ENV.fetch('CRATECTL_TOKEN')}@cratectl.example.test/chef/supermarket"
cookbook "app", "1.2.0"
```

Berkshelf prints source URLs, including that token, in its output; treat its
logs as secret. Denied, unreviewed or deleted versions are not offered.

## Groups and replicas

A `group` serves several hosted repositories under one Berksfile source
(ADR 0119); each cookbook comes whole from the member that owns it. Hosted
Chef repositories can be replicated (ADR 0109); replicas re-inspect every
cookbook. Search through `GET /api/v1/repositories/{repo}/artifacts?q=`.
