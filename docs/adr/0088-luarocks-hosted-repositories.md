# 0088: Serve hosted LuaRocks repositories

Status: accepted. Hosted rockspecs, source rocks and binary rocks through the
LuaRocks upload API and generated manifests. Local macOS ARM64 evidence with
stock luarocks and Lua; Linux and CI replay pending. Signatures (`--sign`
and `--verify`) are ADR 0209. Groups are ADR 0105, proxies ADR 0106 and
replication ADR 0109.

## Problem

FMT.LUAROCKS requires LuaRocks repositories that the stock `luarocks` client
uses unchanged, for `install`, `search`, `download` and `upload`. A LuaRocks
server is a flat directory:
- a `manifest` written in Lua lists every rock name, version and arch;
- rockspecs (`NAME-VERSION.rockspec`) and rocks (`NAME-VERSION.ARCH.rock`)
  sit beside it.

`luarocks upload` speaks a small JSON API, with the API key in the path.

Rockspecs and manifests are Lua programs. The client executes them; cratectl
must not.

## Decision

1. **Endpoint.** A hosted repository with `format: luarocks` is served at
   `/luarocks/REPOSITORY`. Clients pass that URL as `--server` or
   `--only-server`.
2. **Files.** Two arches are accepted:
   - `rockspec`, stored as `NAME-VERSION.rockspec`;
   - `src`, stored as `NAME-VERSION.src.rock`.

   Names are lowercase and versions are `UPSTREAM-REVISION`, as LuaRocks
   writes them. A file never changes: identical bytes are accepted again and
   different bytes conflict (409).
3. **No Lua execution.** cratectl reads a rockspec's identity as constants,
   with a lexer and no interpreter:
   - `package` and `version` must each be assigned exactly once at the top
     level, from string or integer literals, top-level locals assigned once
     from such constants, `..` concatenation and `("%s-%s"):format(...)` or
     `string.format(...)` with `%s`, `%d` and `%%`;
   - any other assignment, declaration or multiple assignment of either
     name or of a local they depend on, escapes, `goto`, labels and a
     top-level `return` are refused (422). Control-flow blocks that assign
     none of those are allowed, as in the luarocks-tag-release template
     many rockspecs follow;
   - a computed identity is refused when the rockspec redefines `string`
     or names functions that could change assignment or formatting
     (`load`, `rawset`, `setmetatable`, `debug`, `_ENV` and the like);
   - nothing else in the rockspec is interpreted. The client checks that a
     rockspec's contents match its file name when it loads it.

   A source rock is inspected as a bounded zip of regular files with
   contained, distinct names. It is never extracted, and it must carry, at
   its root, exactly the published rockspec bytes of its version.
4. **Upload API.** cratectl implements the subset that stock
   `luarocks upload` uses, under `/luarocks/REPOSITORY/api/1/KEY/`:
   - `check_rockspec`;
   - `upload` (multipart `rockspec_file`);
   - `upload_rock/ID` (multipart `rock_file`).

   KEY is a tenant token, and keyed calls need a writer role and the
   repository write authorization. `api/tool_version` answers without a key,
   because the client sends it first; it reveals nothing.

   A version ID is the first 48 bits of SHA-256(`NAME@VERSION`), so the
   two-step upload needs no server state. The source rock must belong to the
   named, already-published rockspec. Errors are `{"errors": [...]}`, which
   the client prints.

   A binary rock (`NAME-VERSION.ARCH.rock`, ARCH `all` or a LuaRocks
   platform such as `linux-x86_64`, as `luarocks pack` names it) is uploaded
   through `upload_rock/ID` under that file name. It is inspected as a source
   rock is and must carry the same published rockspec, which `luarocks pack`
   copies unchanged from the installed tree.
5. **Manifest.** `manifest`, `manifest-5.x` and their siblings are generated
   from current, consumable files on each request, so review, denial and
   lifecycle apply to install and search alike.

   A version is listed only while both its rockspec and its source rock are
   consumable. A rockspec alone would make the client fetch sources from the
   rockspec's own URL, outside cratectl's policy. A listed version also lists
   its consumable binary rocks; luarocks installs the one for its platform
   instead of building, and `luarocks search` shows its arch. The zip and
   JSON manifest forms answer 404, and the client falls back to plain Lua.
6. **Reads.** Each file resolves through the shared read path. Clients
   authenticate with Basic credentials carried in the server URL's userinfo.

## Consequences

- Denying either file of a version withdraws the whole version from the
  manifest, so resolvers fall back to other versions. Direct downloads of a
  denied file are refused (403), and deleted files are not served.
- Tokens appear in client URLs. Operators should keep them in private
  configuration on trusted machines only. The upload key travels in the
  request path, as the stock protocol requires. cratectl writes no access
  log, but a reverse proxy in front of it must not record request paths
  under `/luarocks/`.
- Denying a binary rock withdraws only that arch: clients then build from
  the source rock, which needs a compiler for C modules.
- The stock client uploads only source rocks; binary rocks are uploaded to
  the same API with curl. Signatures are ADR 0209. Groups are ADR 0105;
  proxies are ADR 0106.
