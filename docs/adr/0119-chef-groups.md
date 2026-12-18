# 0119: Serve ordered Chef repository groups by cookbook ownership

Status: accepted. Local macOS ARM64 evidence with stock Berkshelf 8.1.31; no
Linux replay yet.

## Decision

A Chef group's members are 1–32 hosted or proxy Chef repositories, read in
order with the requester's own grants. A cookbook belongs to its explicit
namespace owner (`cookbooks/NAME/`), or else to the first hosted member
holding any version of it, whatever its state, so a denied or deleted version
never falls through to a lower member. A proxy member (ADR 0131) answers only
for a cookbook no hosted member owns: the first, in member order and as the
namespace owner allows, whose universe lists it. The group's universe adds
that proxy's entries, and its version documents and downloads come from the
proxy with the group's revision and review applied. `universe` lists, for each cookbook any member holds, the
owner's consumable versions under the group's and the owner's review; the
version document and download come from the owner through the shared read
path with the group recorded. Publication to a group answers `405`.
