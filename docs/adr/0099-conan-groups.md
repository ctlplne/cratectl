# 0099: Serve ordered Conan groups by recipe-name ownership

Status: accepted. Local macOS ARM64 evidence with stock Conan 2.35.0; no
Linux replay yet.

## Problem

GOAL requires Conan groups (FMT.CONAN.GROUP). A group gives `conan` one
remote over several hosted repositories. The client resolves a reference by
asking for its latest recipe revision, then that revision's packages and
files. Revisions are content hashes, but two members can hold different
revisions of the same reference. If a group merged them, a lower member
could add a newer revision of a recipe another team owns, and the client
would take it as the latest. A group also must not widen anyone's access.

## Decision

1. **Members.** A Conan group's members are 1–32 hosted Conan repositories
   or Conan proxies (ADR 0101), read in order. Groups and other formats are
   refused as members. Each member is read with the requester's own grant,
   so a restricted member stays restricted through the group.
2. **Ownership.** A recipe name belongs to its explicit namespace owner
   (`NAME/`), or else to the first member that holds any file of it, whatever
   its state. A denied, unreviewed, deleted or incomplete revision still holds
   the name, so the group never falls through to a lower member's revisions.
3. **Reads.** The group serves the hosted read surface: `latest`,
   `revisions`, file lists, package search, file downloads and reference
   search. Every one lists only the owner's complete revisions under the
   group's and the owner's review policy, denials and lifecycle state. A
   name with no complete revision answers `404`.
4. **Downloads.** A file is read only from the owner of its recipe name and
   admitted again with the group's revision, so group and member review,
   decisions and grants are checked on every read.
5. **Read-only.** A group refuses uploads with `405`, so `conan upload`
   fails; upload to a hosted member. `conan remove` answers `405`; remove
   from a hosted member.
6. **Proxy members.** Ownership is decided among hosted members only. A
   proxy member serves a recipe only when no hosted member holds its name,
   so a remote never shadows a private recipe, whatever the member order.
   The first proxy member whose remote lists the recipe answers all of its
   routes through the group. Its files are served under the group's policy
   as well as the proxy's. A namespace owner confines a name to its member:
   a name pinned to a hosted member never falls through to a proxy.

## Consequences

- Ownership is by whole recipe name, so two members cannot contribute
  different versions or revisions of one recipe.
- A writer who uploads any file of a name to a higher member takes that name
  in the group, even before the revision completes. Give such names an
  explicit namespace owner.
- Reference search reads every member's files under the narrowest name
  prefix its pattern allows, within the native version limit per member.
- Reference search covers hosted members only, not what proxy members
  could fill.
