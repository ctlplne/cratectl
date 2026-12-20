# 0208: p2 served indexes and group owners

Status: accepted. Local macOS ARM64 evidence with stock Maven 3.10.0 and
Tycho 5.0.4; Linux replay pending.

## Problem

A p2 client resolves against indexes the publisher builds: `artifacts.jar`
and `content.jar`. cratectl served them as published (ADR 0149), which left
two gaps.

1. **Retention.** A retired, denied or unreviewed bundle stayed listed, and
   ADR 0204 therefore left p2 without retention units: retiring an older
   version would only break builds that resolved to it.
2. **Groups.** A group is a composite whose children are its members, and
   p2 clients merge the children themselves, trying the next child when a
   download fails. So a bundle denied at the member that owns it was still
   installed from a later member's copy, the fall-through ADR 0203 closed
   for the other formats.

## Decision

1. **Served indexes.** A hosted repository serves its indexes without the
   artifacts a reader cannot use now: missing, retired, denied, or not yet
   allowed where review is required.
   - `artifacts.jar` loses those artifacts, and `content.jar` loses the
     installable units that name them.
   - Elements are cut by their byte ranges. Every other byte, including
     p2's processing instructions, is kept, and each container's `size`
     counts what is left.
   - When nothing is left out, the stored bytes are served unchanged.
2. **Retention units.** Each bundle, feature or binary id's versions are
   one package, ranked by publication as ADR 0155 ranks every format. A
   retired version leaves the served indexes until it is restored.
3. **Group views.** A group's composite names each hosted member through
   the group's view of it, `/p2/GROUP/members/MEMBER`.
   - The first hosted member holding a bundle, feature or binary id, in any
     state, owns it, as ADR 0094 settled for Pub.
   - A view leaves out what its member cannot serve now, and the ids an
     earlier member holds, and refuses those ids' downloads.
   - A denial at the owner therefore fails resolution closed. Each view
     reads its member under the reader's own grants.
   - Proxy members remain direct children.

## Consequences

- A denial or retirement no longer breaks a build that can resolve around
  it: Tycho simply no longer sees the withheld version.
- A view's indexes are generated per request when anything is left out,
  within the existing 64 MiB index budget.
- Proxy members of a group are not filtered by owner. A bundle a hosted
  member owns can still come from a later proxy member.
- Evidence: `TestP2GroupOwnersAndRetentionWithStockTycho`. Against the
  parent commit, a denial at the owner fell through to the second member's
  copy, and a p2 retention policy was refused.
