# 0116: Serve ordered Puppet repository groups by module ownership

Status: accepted. Local macOS ARM64 evidence with stock OpenVox 9.5.0; no
Linux replay yet.

## Decision

A Puppet group's members are 1–32 hosted or proxy Puppet repositories, read
in order with the requester's own grants. A module (`OWNER-NAME`) belongs to
its explicit namespace owner (`OWNER/` for all of an owner's modules, or
`OWNER/NAME/` for one), or else to the first hosted member holding any
release of it, whatever its state, so a denied or deleted release never
falls through to a lower member. `v3/releases` lists the owner's consumable
releases under the group's and the owner's review, and `v3/files` serves
them from the owner through the shared read path with the group recorded.
Publication to a group answers `405`.

Ownership is decided among hosted members only, so a remote never shadows a
private module whatever the member order. A module no hosted member owns
comes from the first proxy member, in member order or as its namespace owner
names it, whose source lists releases of it. That proxy answers as it does on
its own (ADR 0117): its release listing and digest-pinned files, with the
group recorded, so the group's review applies when a release is served. A
proxy whose source cannot be read fails the request instead of passing the
module to a later member, and a module pinned to a hosted member is never
served from a proxy.

Owner keys were documented as `v3/files/OWNER-NAME-`, which the rule that
every key ends in `/` never admitted; keys are now `OWNER/` and
`OWNER/NAME/`.
