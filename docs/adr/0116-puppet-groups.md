# 0116: Serve ordered Puppet repository groups by module ownership

Status: accepted. Local macOS ARM64 evidence with stock OpenVox 9.5.0; no
Linux replay yet.

## Decision

A Puppet group's members are 1–32 hosted Puppet repositories, read in order
with the requester's own grants. A module (`OWNER-NAME`) belongs to its
explicit namespace owner (`v3/files/OWNER-NAME-`), or else to the first
member holding any release of it, whatever its state, so a denied or deleted
release never falls through to a lower member. `v3/releases` lists the
owner's consumable releases under the group's and the owner's review, and
`v3/files` serves them from the owner through the shared read path with the
group recorded. Publication to a group answers `405`.
