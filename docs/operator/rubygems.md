# RubyGems sources

A hosted repository with `format: rubygems` is a gem source at
`/rubygems/REPOSITORY/`. Stock `gem` installs, searches, pushes and yanks gems,
and stock Bundler resolves Gemfiles through the compact index. The registry
never runs a gemspec, extension build or install hook.

```json
{"name": "gems", "format": "rubygems", "mode": "hosted", "require_review": true}
```

## Configure Bundler

Keep credentials out of the Gemfile. Store a reader token in Bundler's
configuration:

```ruby
source "https://cratectl.example.test/rubygems/gems/"
gem "greeter", "~> 1.0"
```

```sh
bundle config set --global https://cratectl.example.test/rubygems/gems/ "reader:$(cat /private/path/reader.token)"
bundle install
```

## Configure gem

`gem` reads credentials from the source URL. Use this only where the command
line and shell history are private:

```sh
gem install greeter --clear-sources \
  --source "https://reader:TOKEN@cratectl.example.test/rubygems/gems/"
gem search -r greet --clear-sources --source "https://reader:TOKEN@cratectl.example.test/rubygems/gems/"
```

Trust the operator CA in the platform trust store.

## Publish and yank

Store a writer token in `~/.gem/credentials` (mode 0600), as
`:rubygems_api_key: TOKEN` or under the host URL. Then:

```sh
gem push greeter-1.1.0.gem --host https://cratectl.example.test/rubygems/gems
gem yank greeter -v 1.1.0 --host https://cratectl.example.test/rubygems/gems
```

A version is immutable: the same bytes are accepted again, different bytes
return `409`, and a yanked version cannot be pushed again until it is
restored. Yank is the artifact lifecycle delete; restore it with the
lifecycle API or console.

Gems are limited to 64 MiB (256 MiB expanded, 20,000 files). The
specification must be the plain YAML `gem build` writes. Links, escaping
names, unknown archive members, unexpected YAML object tags and mismatched
checksums are refused with `422`.

## Review and indexes

Gems appear at `gems/NAME-VERSION[-PLATFORM].gem` in the Packages view. Under
required review, a gem appears in indexes and downloads only after its exact
digest is allowed. A denied or yanked digest disappears from `versions`,
`info/NAME`, the dependency API, the specs indexes, gemspecs and downloads.

## Proxy

A proxy repository reads an upstream compact index source (ADR 0097):

```sh
cratectl --method POST --path /api/v1/repositories --body-file proxy.json
```

where `proxy.json` is, for example:

```json
{"name": "gems-proxy", "format": "rubygems", "mode": "proxy", "access": "tenant", "require_review": true,
 "settings": {"upstream": {"url": "https://gems.example.test/", "networks": ["203.0.113.0/24"],
                           "credential_ref": "gems-origin", "authentication": "bearer"},
              "cache": {"fresh_seconds": 300, "negative_seconds": 30, "stale_seconds": 0, "require_checksum": true}}}
```

The credential reference names an operator-configured credential, never its
value.
Clients use the proxy URL exactly as a hosted source for `gem install` and
Bundler.

- `versions` is the upstream index, checked line by line. It is discovery
  only, and stock `gem search -r` reads it. Releases the proxy withholds for
  what it holds (denied, deleted, failed, or under review stored but not yet
  allowed) leave it, so a search lists what the proxy would install; with
  nothing withheld it is passed through unchanged (ADR 0217).
- RubyGems before 4, such as Ubuntu 24.04's 3.4, searches the Marshal
  `specs.4.8.gz`, `latest_specs.4.8.gz` and `prerelease_specs.4.8.gz`
  indexes instead. A proxy derives them from `versions`, applying its yank
  markers and leaving out the same withheld releases (ADR 0229), for an
  upstream that lists at most 262,144 releases. A larger upstream, such as
  rubygems.org with about 1.8 million, answers `503` with
  `rubygems_specs_budget`, which older `gem search` reports as no results;
  search such a proxy with RubyGems 4. Installs read the compact index
  either way.
- `info/NAME` is rebuilt from the upstream info file under current policy and
  carries the upstream SHA-256 of each archive and, when the upstream states
  it, the release's `created_at` time, as rubygems.org does. Lines that are
  malformed or carry unknown attributes are never advertised.
- A proxy of `https://rubygems.org/` reads its whole `versions` index (about
  25 MB in December 2026; 64 MiB at most), so its object store must accept
  objects that large.
- Archives are stored under the advertised SHA-256 at
  `sha256/DIGEST/NAME/FULL_NAME.gem`, and their specification must match the
  info line. Different bytes answer `502`; a different specification answers
  `409`. Neither is cached.
- Denial, deletion and review act on the exact digest. Cached releases stay
  available when the source is down, within the cache windows.
- With `require_review`, `info/NAME` lists a release never stored. Its first
  download stores the gem for assessment and is refused, and the release
  stays out of `info/NAME` until its bytes are allowed (first-request
  quarantine, ADR 0173). `versions` is served under review, since stock gem
  needs it to use the compact index.
- Push and yank answer `405`. The Marshal specs indexes and `names` answer
  `404`; the source root answers, so RubyGems 3.4 and later use the compact
  index.
- A proxy is a replication source of the gems it cached (ADR 0197): its feed
  lists each at `gems/FULL_NAME.gem`, so a hosted replica serves exactly the
  archives clients fetched through the proxy, and a denial at the proxy
  withdraws one from the replica on its next pass. See the replication guide.

## Group

A group gives clients one source over RubyGems repositories in order
(ADR 0098):

```json
{"name": "gems-all", "format": "rubygems", "mode": "group", "access": "tenant",
 "settings": {"members": ["gems-team", "gems-shared"], "namespace_owners": {"words/": "gems-shared"}}}
```

- A gem name belongs to its explicit namespace owner, or else to the first
  member holding any archive of it. All of its releases come from that
  member; a lower member's releases of the same name are never served.
- A denied, unreviewed or deleted owner release keeps the name, so the gem
  disappears rather than falling through to another member's bytes.
- Indexes, the dependency API, gemspecs and downloads follow the owner. The
  group's and the owner's review policy apply, and readers need access to
  the group and the owning member.
- Push and yank answer `405`; publish to a hosted member.
- Members may also be proxies. A proxy member serves only gem names that no
  hosted member holds, whatever the order, so a public source cannot shadow
  a private gem; a name pinned to a hosted member with `namespace_owners`
  never comes from a proxy. The group's `versions` index then merges the
  proxy's upstream index with the hosted gems, so Bundler resolves either,
  and `gem` reads the compact index. `gem search` lists hosted gems only.

## Signatures

An administrator can require gems signed by publishers you trust (ADR 0218).
Give a hosted or proxy repository's signature policy the publishers' root
certificates, the `gem-public_cert.pem` that `gem cert --build` writes:

```sh
cratectl --method PUT --path /api/v1/repositories/gems/signature-policy --body-file policy.json
```

where `policy.json` is `{"policy": {"rubygems_certificates": ["-----BEGIN
CERTIFICATE-----\n..."], "require_signed": true}}`.

Publishers sign with `s.signing_key` and `s.cert_chain` in the gemspec. Under
the policy a gem must verify as `gem install -P HighSecurity` verifies it:
every member signed by the chain's last certificate, the chain linked from a
self-signed root that one of the policy's certificates matches by subject and
public key, every certificate valid when the gem is published. A push of an
unsigned gem answers 422 `rubygems_signature_required` while signatures are
required, and one whose signatures do not verify 422
`rubygems_signature_invalid`. A proxy refuses to cache such gems, and a hosted
replica under a policy verifies what it pulls.

Each read applies the current policy: a gem's recorded signatures must still
verify under the current roots, at the time they were first verified, and a
gem without them is served only while signatures are not required. Removing a
root withholds the gems it signed from indexes and downloads (403
`rubygems_signature_policy_unsatisfied`) until it is trusted again. Gems
stored before the policy count as unsigned. Clients can still verify for
themselves with `gem install -P HighSecurity` after `gem cert --add`.

## Limits

A group's merged `versions` index is rebuilt on each request and sent
whole, and takes each proxy member's upstream index unfiltered. Without a
signature policy the registry stores gem signatures in the archive but does
not verify them.
