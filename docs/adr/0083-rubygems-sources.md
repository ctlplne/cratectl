# 0083: Serve hosted RubyGems sources

Status: accepted. Hosted mode. Local macOS ARM64 evidence with stock RubyGems
3.0.3 and Bundler 1.17.2; no Linux or CI replay yet.

## Problem

GOAL requires RubyGems and Bundler (FMT.RUBYGEMS): indexes, gems and
dependency resolution. Clients read two generations of index. Bundler and
current RubyGems use the compact index (`versions`, `info/NAME`). Older
RubyGems uses the dependency API and specs indexes, and every RubyGems
version reads the gemspec of the chosen release as Ruby Marshal data. A gem
carries a YAML specification whose tags name Ruby classes, and gems may run
extension builds when installed.

## Decision

1. **Format and endpoint.** Repositories use `format: rubygems` and are
   served at `/rubygems/REPOSITORY/`. Only hosted mode exists; proxy and group
   repositories return 404 until each has its own qualified design.
2. **Identity.** Names follow RubyGems rules (letters, digits, `.`, `_`, `-`,
   at least one letter, at most 100 characters) and are case-sensitive, as
   clients treat them. Versions are dotted segments starting with a digit;
   a letter makes a prerelease. Archives are stored at
   `gems/NAME-VERSION[-PLATFORM].gem`, the file name clients request.
3. **Publication.** `POST api/v1/gems` takes the raw archive `gem push` sends,
   with the tenant credential as the `Authorization` value. Bytes are staged
   and synced before inspection; the reference commits through the shared
   mutation journal. Same bytes are idempotent, different bytes conflict and
   a deleted version cannot be republished until restored.
4. **Bounded, inert inspection.** `internal/rubygem` reads the outer tar (at
   most 64 MiB) and accepts only `metadata.gz`, `data.tar.gz`,
   `checksums.yaml.gz` and their `.sig` files. The specification (at most
   1 MiB expanded) is decoded as YAML without aliases, anchors or merge keys,
   and only the `Gem::Specification`, `Gem::Version`, `Gem::Requirement` and
   `Gem::Dependency` tags are allowed. `data.tar.gz` is read to its end (at
   most 256 MiB expanded, 20,000 members); names must stay inside the gem and
   links or special files are refused. Recorded SHA256 checksums must match.
   Nothing is executed and no Marshal data is ever loaded.
5. **Consumption.** Index documents are generated from validated metadata in
   one read snapshot:
   - the compact index (`versions`, `names`, `info/NAME`), with the archive
     sha256 as `checksum` and a quoted MD5 `ETag` so Bundler's range updates
     verify;
   - the dependency API (`api/v1/dependencies`, Marshal or `.json`);
   - `specs`, `latest_specs` and `prerelease_specs` (`.4.8.gz`);
   - `quick/Marshal.4.8/FULL_NAME.gemspec.rz`, written by a Marshal encoder
     that follows `Gem::Specification#_dump`.

   Archives and gemspecs go through the shared resolution path, and indexes
   apply the same review, current denial and lifecycle filters.
6. **Lifecycle.** `gem yank` maps to the artifact lifecycle delete, bound to
   the exact digest and revision read in the same request. It needs a writer.
   Restore is an explicit lifecycle action.

## Consequences

- Platform gems are stored with their platform; gems with a structured
  platform object in their specification are refused.
- Gem signatures are stored with the archive and verified by clients that
  request a trust policy; the registry does not verify them.
- Proxies, groups and replication remain planned.
