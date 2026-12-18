# 0103: Serve ordered Swift groups by package-identity ownership

Status: accepted. Local macOS ARM64 evidence with stock SwiftPM (Apple Swift
6.4); no Linux replay yet.

## Problem

GOAL requires Swift package groups (FMT.SWIFT.GROUP). A group gives SwiftPM
one registry URL over several hosted Swift registries (ADR 0082). SwiftPM
picks the newest release that matches a requirement and records the archive
checksum it was served. If a group merged releases of one identity from
several members, a lower member could add a newer release of a package
another team owns. A group also must not widen anyone's access.

## Decision

1. **Members.** A Swift group's members are 1–32 hosted or proxy Swift
   repositories, read in order. Groups and other formats are refused. Each member is read
   with the requester's own grant, so a restricted member stays restricted
   through the group.
2. **Ownership.** A package identity `scope.name` belongs to its explicit
   namespace owner, or else to the first member that holds any release of it,
   whatever its state. Owner prefixes are the lowercase keys `SCOPE/` (a
   whole scope) or `SCOPE/NAME/`; the longest wins. Identities compare
   without case, as in hosted registries. A denied, unreviewed or deleted
   release still holds the identity, so the group never falls through to a
   lower member's different bytes. Only hosted members own identities. A
   proxy member answers only for an identity no hosted member owns, and
   only if the namespace owner allows it: the first such proxy, in member
   order, whose remote catalog of the package resolves serves it, under the
   group's review as well as its own. Identifier lookup for such an identity
   reads the first proxy member caching a release of it.
3. **Reads.** Release lists, release metadata (with the archive checksum),
   manifests and archives come only from the owner, under the group's and the
   owner's review policy, denials and lifecycle state. Release URLs name the
   group. Archives are admitted again with the group's revision on every read.
4. **Identifier lookup.** `identifiers?url=URL` answers an identifier only
   when its owner holds a consumable release that declares the URL. A member
   that does not own an identity cannot add it. At most 256 candidate
   identifiers are considered per lookup; more answer the metadata limit.
5. **Read-only.** A group refuses publication with `405`; publish to a hosted
   member. `POST /login` answers as a read, so stock
   `swift package-registry login` works against the group URL (added with
   ADR 0104; before it, the shared router refused it).

## Consequences

- Ownership is by whole identity, so two members cannot contribute different
  releases of one package.
- `Package.resolved` made through a group records the owner's checksums; a
  change of owner changes them and SwiftPM refuses the mismatch.
- Swift proxies are ADR 0104. Since proxy members were added, a cached
  remote release no longer owns an identity, so a proxy cannot shadow a
  hosted package. Signed releases are ADR 0160.
