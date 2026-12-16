# 0125: APT groups and replication

Status: accepted. Local macOS ARM64 evidence with stock dpkg-deb, gpg and
apt 3.0.4 from Debian 13 in a container; no Linux replay yet. APT proxies
are future work.

## Problem

GOAL section 5 requires APT groups and replication with the same
governance as hosted APT repositories (FMT.APT.*). Every Debian index must
be named by an InRelease that the customer signs; cratectl never signs.

## Decision

1. **Groups.** An APT group has the same distribution layout as each of
   its hosted members. Its Packages index merges the members' consumable
   packages, each pool path from the first member holding it. The group's
   administrator signs the group's own InRelease over that merged index,
   which is the only write a group accepts. Pool files are served from the
   owning member.
2. **Binding.** As for hosted repositories (docs/operator/apt.md), an
   InRelease is served only while its SHA-256 entries match the live
   index. A denial, review requirement or retirement that changes the
   index fences the InRelease with 409 until an administrator signs the
   new index. A replacement InRelease must be issued later than the one it
   replaces.
3. **Replication.** APT repositories replicate. A replica re-inspects every
   package's control file, and parses the source's InRelease against its own
   distribution. It serves that InRelease only while its own index matches
   the signed digests, so a partial or diverged replica never serves a
   Release that names other bytes.

## Consequences

Stock apt verifies every group and replica Release against the customer's
own key. Index changes in a group require the group's administrator to
re-sign, like hosted repositories.
