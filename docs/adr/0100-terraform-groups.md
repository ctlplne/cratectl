# 0100: Serve ordered Terraform groups by module and provider ownership

Status: accepted. Local macOS ARM64 evidence with stock OpenTofu 1.12.6; no
HashiCorp Terraform or Linux replay yet.

## Problem

GOAL requires Terraform/OpenTofu groups (FMT.TERRAFORM.GROUP). A group gives
clients one registry address over several hosted repositories, for modules
(ADR 0084) and providers (ADR 0085). Clients pick the newest version that
matches a constraint, so if a group merged versions from several members, a
lower member could add a newer version of a module or provider another team
owns. A provider's address names a namespace, and a hosted repository's name
is its namespace, so a group needs its own. A group also must not widen
anyone's access.

## Decision

1. **Members.** A Terraform group's members are 1–32 hosted Terraform
   repositories or Terraform proxies (ADR 0102), read in order. Groups and
   other formats are refused. Each member is read with the requester's own
   grant, so a restricted member stays restricted through the group.
2. **Modules.** A module `NAMESPACE/NAME/SYSTEM` belongs to its explicit
   namespace owner (`modules/NAMESPACE/NAME/SYSTEM/`, or a shorter prefix
   such as `modules/NAMESPACE/`), or else to the first hosted member that
   holds any version of it, whatever its state. Module sources are
   `HOST/GROUP__NAMESPACE/NAME/SYSTEM`.
3. **Providers.** A group is its own provider namespace: providers are
   `HOST/GROUP/TYPE`. A type belongs to its explicit owner
   (`providers/TYPE/`), or else to the first hosted member holding any file
   of `MEMBER/TYPE`. The group serves the owner's versions, files and signing
   key under its own address.
4. **Reads.** Version lists, search, download descriptions and direct reads
   come only from the owner, under the group's and the owner's review
   policy, denials and lifecycle state. A denied, unreviewed or deleted
   owner version still holds the module or type, so the group never falls
   through to a lower member.
5. **Grants.** Download grants issued by a group name the group and the
   owner's stored path. Redemption resolves the owner again under the
   group's current revision, so a denial after issue, a new owner or a lost
   grant refuses the grant.
6. **Read-only.** A group refuses publication with `405`; publish to a hosted
   member.
7. **Proxy members.** Ownership is decided among hosted members only. A
   proxy member serves a module or provider type only when no hosted member
   holds it, so a remote never shadows a private module or provider,
   whatever the member order. The first proxy member whose remote lists it
   answers its version list and download descriptions through the group; a
   provider keeps the proxy's namespace, which is its remote's. Grants name
   the group, and redemption resolves the proxy's cached file again under
   the group's policy. A reviewed group lists and grants only versions
   allowed in the proxy. A namespace owner confines a module or type to its
   member: one pinned to a hosted member never falls through to a proxy.

## Consequences

- Ownership is by whole module or provider type, so two members cannot
  contribute different versions of one.
- A lock file made through a group records the owner's provider hashes; a
  change of owner changes them and clients refuse the mismatch.
- Search through a group covers hosted members only.
- Provider network mirrors remain planned; replication is ADR 0109.
