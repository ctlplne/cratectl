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

## Limits

Hosted mode only: proxy, group and replication are not implemented. The
registry stores gem signatures but does not verify them.
