# 0203: Group owners keep withheld content

Status: accepted. Local macOS ARM64 evidence with the stock clients named
below; Linux replay pending.

## Problem

ADR 0094 settled who answers for a name in a group: the first member that
holds any version of it, whatever that version's state. A denied,
unreviewed or retired version still holds the name, so the group never
falls through to a lower member's copy. Several groups decided ownership
from consumable content instead (DEFECT.0211):

- APT, RPM, APK and opkg groups merged their members' indexes after
  dropping withheld packages. A path the first member withheld was then
  listed from a lower member that held its own copy. Downloads still went
  to the first member and failed, so the index offered what the group
  would not serve.
- Vagrant group catalogs did the same with box files.
- Nix groups skipped a member whose narinfo or NAR was denied and served
  the store path from the next member.
- Bower and VCS groups chose the first hosted member with a consumable
  version or tag. A member whose versions were all withheld passed the
  package or repository to a lower member's copy.
- Skills groups consulted proxy members for a slug whose hosted owner had
  no consumable version, in listings and in single-slug views. A direct
  download of a version the hosted owner lacked also reached the proxy's
  copy.

GOAL.md requires the resulting state of a policy decision to hold at group
endpoints.

## Decision

1. **Ownership.** In every group above, the first member holding a name
   or path owns it, whatever the state of what it holds. APT, RPM, APK,
   opkg and Vagrant own by exact path, as their downloads always did. Nix
   owns by store-path hash. Bower owns by package name and VCS by
   repository name, among hosted members in member order. Skills owns by
   slug among hosted members, under the slug's namespace owner.
2. **Indexes and catalogs.** A member's packages are listed only where no
   earlier member holds the same path in any state. One SQL condition
   (`heldByEarlierMember`) carries this rule for APT, RPM, APK, opkg and
   Vagrant, so the index and the download agree.
3. **Nix.** A member holding a narinfo answers for its store path. A
   denied narinfo or NAR there makes the path absent from the group
   (`404`), as Nix expects of a missing path; a lower member's copy is
   never served.
4. **Bower and VCS.** A hosted member holding any version or tag owns the
   name through the group, even while none is consumable. The group then
   offers that member's consumable versions only, possibly none.
5. **Skills.** A proxy member never answers for a slug a hosted member
   owns: not in single-slug views, listings or search, and not for a
   download of a version the hosted owner lacks. Responses rendered from a
   proxy catalog carry its cache outcome in `X-Cratectl-Cache`, as other
   proxied metadata does, so the stale window is visible to operators.
6. **p2.** A p2 group is a composite repository (ADR 0149): the client reads
   each member itself and merges them. The group decides no owner, so this
   rule cannot apply there. A member's own denial withholds its copy from
   that member's metadata, and the other members' copies are separately
   governed. ADR 0208 later applies this rule to p2 groups' hosted members
   through the group's view of each.

## Consequences

- A lower member's copy of a withheld package stays hidden while the
  first member holds it, even after the first member's copy is retired.
  Purging the first member's copy hands the path or name to the next
  member.
- Index queries for groups check earlier members with one indexed lookup
  per row, bounded by the 32-member limit.
- The journeys of each format deny the owner's copy and show, with the
  stock client, that the group neither lists nor serves the lower
  member's copy until the denial is lifted.
