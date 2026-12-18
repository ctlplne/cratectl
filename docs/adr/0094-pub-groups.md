# 0094: Serve ordered Pub groups by package-name ownership

Status: accepted. Local macOS ARM64 evidence with stock dart 3.14.2; no
Linux or CI replay yet.

## Problem

GOAL requires Pub groups (FMT.PUB.GROUP). A group gives `dart pub` one
hosted URL over several hosted repositories. Pub resolves a package by name
from one listing. If versions of one name came from several members, a lower
member could add or replace versions of a package another team owns. A group
also must not widen anyone's access.

## Decision

1. **Members.** A Pub group's members are 1–32 hosted or proxy Pub
   repositories, read in order. Groups and other formats are refused as
   members. Each member is read with the requester's own grant, so a
   restricted member stays restricted through the group.
2. **Ownership.** A package name belongs to its explicit namespace owner
   (`NAME/`), or else to the first member that holds any version of it,
   whatever its state. A denied, unreviewed or deleted version still holds
   the name, so the group never falls through to a lower member's different
   bytes.
3. **Listing.** `GET /pub/GROUP/api/packages/NAME` lists only the owner's
   consumable versions. Denials, lifecycle deletion and the group's and the
   owner's review policy apply. The listing has the hosted repository's
   shape. Each archive URL is the group locator
   `sha256/DIGEST/NAME-VERSION.tar.gz`. A name with no consumable version
   answers `404`.
4. **Downloads.** A pinned locator is served only when the current owner
   holds that version with exactly that digest under current policy. A digest
   held by another member answers `409`. Downloads go through the shared
   resolution path, so group and member review, decisions and grants are
   checked again at admission.
5. **Read-only.** A group refuses publication with `405`; publish to a hosted
   member.
6. **Proxy members.** Ownership is decided among hosted members only, so a
   remote never shadows a private package whatever the member order. A name
   no hosted member owns comes from the first proxy member, in member order
   or as its namespace owner names it, whose source lists it. That proxy
   answers as it does on its own (ADR 0093), with the group's URLs and the
   group's review as well as its own. A proxy whose source cannot be read
   fails the request instead of passing the name to a later member, and a
   name owned by a hosted member is never served from a proxy.

## Consequences

- Ownership is by whole package name, so two members cannot contribute
  different versions of one package.
- Replication remains planned.
