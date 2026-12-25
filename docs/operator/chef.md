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

`knife supermarket search`, `list`, `show`, `download` and `install` read hosted
repositories, groups and proxies ([ADR 0259](../adr/0259-supermarket-answers-for-knife.md)).
Name the repository in knife's configuration:

```ruby
knife[:supermarket_site] = "https://token:#{ENV.fetch('CRATECTL_TOKEN')}@cratectl.example.test/chef/supermarket"
ssl_ca_file "/path/ca.crt"
```

`knife supermarket share` signs with the key of a Chef user and is not supported.
Publish with curl as above. The community build of these tools, Cinc Workstation,
runs without accepting a licence.

## Groups and replicas

A `group` serves several repositories under one Berksfile source (ADR
0119); each cookbook comes whole from the member that owns it. Hosted
members own cookbooks first. A proxy member answers only for a cookbook no
hosted member holds: the first proxy member, in order, whose universe lists
it serves it, unless its namespace owner (`cookbooks/NAME/`) names another
member. The group's universe adds those cookbooks from the proxy's, and the
group's review applies to the cookbooks a proxy member serves. Hosted
Chef repositories can be replicated (ADR 0109); replicas re-inspect every
cookbook. Search through `GET /api/v1/repositories/{repo}/artifacts?q=`, or
a hosted repository's cookbooks through the Supermarket's own search,
`GET /chef/{repo}/api/v1/search?q=`, and one cookbook through
`GET /chef/{repo}/api/v1/cookbooks/NAME`.

## Proxy

A proxy repository names an upstream Supermarket in `settings.upstream`, for example `https://supermarket.chef.io/` (ADR 0131). Berkshelf uses the proxy's URL as its `source`. The universe is cached under the cache policy. Cookbook archives are cached on first download, and only when their `metadata.json` matches the requested version. Add any separate download host to `settings.download_sources`.

The public Supermarket redirects each cookbook download to its object storage with a query, so a proxy of it needs that storage as a download source that allows signed queries:

```json
{"name": "supermarket", "format": "chef", "mode": "proxy",
 "settings": {"upstream": {"url": "https://supermarket.chef.io/", "networks": ["0.0.0.0/0", "::/0"]},
              "download_sources": [{"url": "https://supermarket-production-cookbooks.s3.amazonaws.com/cookbook_versions/tarballs/",
                                    "networks": ["0.0.0.0/0", "::/0"], "allow_signed_query": true}],
              "cache": {"fresh_seconds": 3600, "stale_seconds": 86400, "negative_seconds": 60}}}
```

Its universe is about 8 MB and marked `max-age=0`: the proxy revalidates it on each request with its ETag, so the blob store's object limit must admit it.
