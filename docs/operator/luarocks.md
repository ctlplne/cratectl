# LuaRocks repositories

A hosted repository with `format: luarocks` serves Lua rocks to stock
`luarocks` at `/luarocks/REPOSITORY`. A group of hosted repositories is
served the same way.

```json
{"name": "rocks", "format": "luarocks", "mode": "hosted", "require_review": false}
```

## Publish

Upload a rockspec with a writer token as the API key. The client packs and
sends the source rock for the same version:

```bash
luarocks upload words-1.0-1.rockspec --server=https://cratectl.example.test/luarocks/rocks --temp-key="$CRATECTL_WRITER_TOKEN"
```

Use `--temp-key` so the key is not saved to the client's upload
configuration. `--sign` is not supported.

## Install and search

Readers pass the repository with a token in the URL:

```bash
luarocks install greeter --only-server="https://rocks:$CRATECTL_READER_TOKEN@cratectl.example.test/luarocks/rocks"
```

Keep that URL in private configuration on trusted machines only.

## Behaviour

- cratectl never runs rockspecs. `package` and `version` must be plain
  top-level string literals, each assigned once. A rockspec that computes
  them, escapes them or uses top-level control flow is refused.
- A source rock must contain, at its root, exactly the rockspec published for
  its version.
- Published files never change. Uploading identical bytes again succeeds;
  different bytes for an existing version are refused, even with
  `luarocks upload --force`. Increment the revision instead.
- The manifest lists a version only while both its rockspec and source rock
  are consumable. Deny either file to withdraw the version.
- Approve, deny, delete and restore files with the usual decision and
  lifecycle APIs. Their paths are `NAME-VERSION.rockspec` and
  `NAME-VERSION.src.rock`.
- Binary rocks and proxies are not implemented.

## Group hosted repositories

A repository with `mode: group` gives `luarocks` one server URL over ordered
hosted LuaRocks repositories:

```json
{"name": "rocks-all", "format": "luarocks", "mode": "group",
 "settings": {"members": ["rocks-team", "rocks-shared"],
              "namespace_owners": {"words/": "rocks-shared"}}}
```

Each rock name belongs to one member:
- its explicit owner, keyed by the exact lowercase name and a slash; or
- the first member that holds any rockspec or source rock of that name, in
  any state.

The group's manifest lists, and the group serves, that rock's versions only
from its owner. A lower member's newer version of an owned rock is never
offered. If the owner's file is denied, deleted or unreviewed, the version
disappears from the group instead of coming from another member.

Readers need access to the group and to the owning member. Review on the
group or on the owner applies. Uploading to a group answers `405`; upload to
a hosted member. See ADR 0105.
