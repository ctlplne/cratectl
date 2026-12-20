# 0106: Proxy remote LuaRocks servers by verified rock

Status: accepted. Local macOS ARM64 evidence with stock LuaRocks 3.13.0 and
Lua 5.5 against a cratectl hosted repository and against luarocks.org as the
remote; no Linux replay yet.

## Problem

GOAL requires LuaRocks proxies (FMT.LUAROCKS.PROXY). A proxy gives `luarocks`
one server URL that serves a remote LuaRocks server's rocks from a durable
cache, under cratectl's policy, and keeps serving cached rocks while the
remote is down.

A LuaRocks server publishes no checksums or signatures. Its manifest and
rockspecs are Lua programs, which cratectl must not execute (ADR 0088).

## Decision

1. **Endpoint.** A repository with `format: luarocks` and `mode: proxy` is
   served at `/luarocks/REPOSITORY`, like a hosted one, with an approved
   upstream URL: the remote root that serves `manifest`.
2. **Catalog.** The remote `manifest` is read with a literal-only parser:
   - top-level `NAME = TABLE` assignments of literal tables, strings,
     numbers and booleans, at most 8 levels deep;
   - variables, calls, operators, escapes and control flow are refused;
   - only the `repository` table is kept, with a bound on its fields;
   - the manifest is at most 32 MiB.

   The proxy keeps, as a cached catalog, the versions whose entries list
   both a rockspec and a source rock and whose name and version are valid,
   with the binary rock arches (`all` or a platform) each lists. At most
   200,000 versions and binary arches are kept. The catalog uses the
   repository's cache lifetimes.
3. **Verified fills.** Files are filled as uploads are accepted:
   - a rockspec must declare, as constants cratectl reads without running
     Lua (ADR 0088), the package and version its file name gives;
   - a source or binary rock is filled only after its rockspec, and must be
     a bounded zip that carries exactly the cached rockspec bytes at its
     root. The completing transaction refuses a rock whose recorded rockspec
     digest is not the cached one.
   Since the remote publishes no checksums, the first bytes that verify are
   kept: a cached file is never fetched again, so a remote that later serves
   other bytes for a version can neither replace nor withdraw it.
4. **Manifest.** The proxy's manifest is generated on each request from the
   catalog and lists a version unless:
   - either of its files is denied or deleted;
   - a fill of either file failed within the retry window;
   - a fill of either file never verified (a rockspec naming another rock,
     an invalid source rock, or one carrying another rockspec).

   Under review, and while the catalog is served stale because the remote is
   down, only versions whose rockspec and source rock are both cached and
   consumable are listed.
5. **Reads.** A file is served only when the catalog offers its version. A
   source-rock read fills the rockspec first; the rockspec's own decision
   governs only its own reads, as for hosted rocks. Cached files are read
   through the shared resolution path with review, denial and lifecycle.
6. **Read-only.** A proxy refuses the upload API with `405`. A LuaRocks
   proxy may be a group member, consulted only for rock names no hosted
   member owns (ADR 0105).

## Consequences

- Integrity is trust on first verified fill. A remote that serves
  consistent but malicious rockspec and source rock bytes the first time is
  cached as it served them; review is the control for that.
- Against luarocks.org, the proxy reads the public manifest (about 4.7 MB of
  Lua) and serves rocks downloaded from its root. About a third of the
  rockspecs sampled there compute their version from locals,
  concatenation or `format` (the lunarmodules family and the
  luarocks-tag-release template); cratectl reads those as constants.
  Rockspecs whose identity is not constant are refused and withdrawn from
  the manifest.
- A listed version also lists the binary rocks the catalog offers for it,
  except those denied, deleted or unverified; under review or while stale,
  only binary rocks cached and consumable. Signature files are filled after
  the files they sign and bound to their bytes (ADR 0209); replication is
  ADR 0109.
