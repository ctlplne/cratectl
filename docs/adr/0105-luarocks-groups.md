# 0105: Serve ordered LuaRocks groups by rock-name ownership

Status: accepted. Local macOS ARM64 evidence with stock LuaRocks 3.13.0 and
Lua 5.5; no Linux replay yet.

## Problem

GOAL requires LuaRocks groups (FMT.LUAROCKS.GROUP). A group gives `luarocks`
one server URL over several hosted LuaRocks repositories (ADR 0088). The
client reads one manifest and installs the newest version that satisfies a
dependency. If a group merged versions of one rock from several members, a
lower member could add a newer version of a rock another team owns, and the
resolver would pick it. A group also must not widen anyone's access.

## Decision

1. **Members.** A LuaRocks group's members are 1–32 hosted LuaRocks
   repositories, read in order. Groups, proxies (ADR 0106) and other formats
   are refused. Each member is read with the requester's own grant, so a
   restricted member stays restricted through the group.
2. **Ownership.** A rock name belongs to its explicit namespace owner, or
   else to the first member that holds any rockspec or source rock of it,
   whatever its state. Owner prefixes are an exact lowercase rock name and a
   slash (`words/`). A name that extends another (`words-extra`) is its own
   rock. A denied, unreviewed or deleted file still holds the name, so the
   group never falls through to a lower member's different bytes.
3. **Manifest.** The group's manifest is generated on each request from one
   snapshot of every member's rock files. It lists a rock's versions only
   from its owner, and only while both the rockspec and the source rock of a
   version are consumable under the group's and the owner's review policy,
   denials and lifecycle state. Every member file counts toward the native
   version limit, because each can decide ownership.
4. **Files.** A rockspec or source rock is read only from the owner of its
   name, under the same policy, and admitted again with the group's revision
   on every read.
5. **Read-only.** A group refuses the upload API with `405`, whatever the
   key; upload to a hosted member. The unauthenticated `api/tool_version`
   probe still answers, because it reveals nothing.

## Consequences

- Ownership is by whole rock name, so two members cannot contribute
  versions of one rock.
- Moving a rock to another member changes the group's answer only when the
  first member no longer holds any file of it, or when an operator sets an
  explicit owner.
- LuaRocks proxies are ADR 0106 and cannot be members. Binary rocks and
  replication remain planned.
