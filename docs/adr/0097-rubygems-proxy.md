# 0097: Proxy upstream RubyGems sources by pinned digest

Status: accepted. Local macOS ARM64 evidence with stock RubyGems 4.1.0 and
Bundler 4.1.0 on Ruby 4.0.10, and RubyGems 3.0.3 and Bundler 1.17.2 on Ruby
2.6.10. The first Linux run with RubyGems 3.4.20 failed, as described in
decision 8.

## Problem

GOAL requires RubyGems proxies (FMT.RUBYGEMS.PROXY). An upstream source
serves the compact index:

- `versions`, an append-only index of every gem name, its releases and the
  MD5 of its info file;
- `info/NAME`, one line per release with its runtime dependencies, Ruby and
  RubyGems requirements and the SHA-256 of its `.gem` archive;
- `gems/FULL_NAME.gem` archives.

Clients build archive URLs themselves from the source URL, so a proxy cannot
rewrite them. The info files are mutable. A proxy must not serve bytes an
info line did not advertise, must keep serving admitted bytes when the
source is down, and must apply current policy to every answer.

Bundler decides whether to fetch `info/NAME` from the `versions` checksum: a
name missing from `versions` is never fetched. Stock `gem install` probes
`versions` and then resolves through `info/NAME` only.

## Decision

1. **Versions index.** The proxy fetches the upstream `versions` through the
   shared fenced retrieval lease and cache policy, stores it unchanged and
   serves it with a `Repr-Digest` over the whole index.
   `rubygem.CheckVersionsIndex` reads the stored bytes: UTF-8 text, at most
   64 MiB, a `---` header line, LF line endings and, after the header, lines
   of a name, a version list and a 32-hex-digit MD5. The index is discovery
   only. Nothing is installed from it, and its listings are not filtered.
2. **Admitted info files.** For each gem a client asks about, the proxy
   fetches `info/NAME` and keeps it as a catalog at
   `rubygems-catalog/info/NAME`. `rubygem.ParseInfo` reads at most 8 MiB of
   UTF-8 text and the native version limit (at most 10,000 releases). A
   release is kept only when:
   - its version and platform are canonical and appear once;
   - its dependencies have valid names and requirements with an operator;
   - its attributes are exactly a lowercase SHA-256 `checksum` and optional
     `ruby` and `rubygems` requirements and `created_at` time.

   Any other line, including one with an unknown attribute, is skipped and
   never advertised. rubygems.org states each release's publication time as
   `created_at`; it is kept when it is an RFC 3339 time, passed on in the
   rebuilt line, and takes no part in resolution. Before it was read,
   every rubygems.org release was skipped and a proxy of rubygems.org
   installed nothing.
3. **Rebuilt info files.** The served `info/NAME` is rebuilt from the
   admitted catalog under current policy. It begins with a
   `cratectl-catalog: sha256:DIGEST` line before `---`. Clients ignore lines
   before `---`. The line makes the file differ from the upstream one, so its
   MD5 never equals the upstream checksum in `versions`. Clients therefore
   always revalidate it against the proxy's MD5 `ETag`, and policy changes
   take effect at once.
4. **Pinned archives.** A request for `gems/FULL_NAME.gem` or
   `quick/Marshal.4.8/FULL_NAME.gemspec.rz` is matched to a release of an
   admitted info file. A name containing `-` can make the file name
   ambiguous; the first of at most four candidate names whose info file lists
   the release wins. The archive is stored at
   `sha256/DIGEST/NAME/FULL_NAME.gem` with the advertised SHA-256 as the
   expected digest. It is inspected with the hosted rules. The inspected
   name, version, platform, runtime dependencies and Ruby and RubyGems
   requirements must equal the info line; constraint order does not matter.
   - Different bytes fail the fill with `upstream_integrity_failure` (`502`).
   - A different specification fails it with
     `upstream_rubygems_binding_changed` (`409`).

   Nothing is cached in either case. The gemspec is generated from the stored
   archive's checked specification after policy is checked again.
5. **Dependency API.** `api/v1/dependencies` answers from admitted info files
   for clients that predate the compact index.
6. **Policy.** Current digest denials, lifecycle deletion and required review
   apply to info files, the dependency API, gemspecs and downloads. Under
   review an info file lists only allowed, cached releases. A failed or
   negative fill hides that release until its retry window ends. An info
   file with no remaining release answers `404`.
7. **Offline service.** The admitted index, info catalogs and cached archives
   are served within the configured fresh and stale windows when the source
   fails. This holds after a restart too. An uncached release is unavailable.
8. **Read-only.** A proxy refuses `gem push` and `gem yank` with `405`. It
   serves no `names` or Marshal specs indexes (`404`). Its source root
   answers `GET` and `HEAD`. RubyGems 3.4 probes the root to choose the
   compact index and otherwise falls back to the Marshal specs indexes; that
   fallback failed the first Linux run.

## Consequences

- `versions` advertises upstream releases that policy may withhold. Such a
  release is absent from `info/NAME` and fails closed on download.
- `gem search` and `gem list -r` read the passed-through index and are not
  filtered; they are not qualified as search.
- A proxy may be a group member, consulted only for names no hosted member
  owns (ADR 0098); replication is ADR 0109.
- Proxying rubygems.org is bounded by the 64 MiB versions limit and is not
  qualified. Signed gems are stored but their signatures are not verified.
