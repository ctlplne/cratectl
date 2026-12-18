# 0096: Serve ordered Ansible groups by collection ownership

Status: accepted. Local macOS ARM64 evidence with stock ansible-galaxy
(ansible-core 2.22.1). No Linux or CI replay yet.

## Problem

GOAL requires Ansible groups (FMT.ANSIBLE.GROUP). A group gives
`ansible-galaxy` one Galaxy v3 URL over several hosted repositories. The
client resolves a collection from one version list. If versions of one
collection came from several members, a lower member could add or replace
versions of a collection another team owns. A group also must not widen
anyone's access.

## Decision

1. **Members.** An Ansible group's members are 1–32 hosted or proxy Ansible
   repositories, read in order. Groups and other formats are refused as
   members. Each member is read with the requester's own grant, so a
   restricted member stays restricted through the group.
2. **Ownership.** A collection belongs to its explicit namespace owner, or
   else to the first member that holds any version of it, whatever its state.
   An owner key is either `NAMESPACE/NAME/` or `NAMESPACE/` for a whole
   namespace; the longer key wins. Other keys are refused. A denied,
   unreviewed or deleted version still holds the collection, so the group
   never falls through to a lower member's different bytes.
3. **Lists and details.** The collection, version list and version detail
   come only from the owner's consumable versions. Denials, lifecycle
   deletion and the group's and the owner's review policy apply. They have
   the hosted repository's shapes, except that each detail's `download_url`
   is the group locator `sha256/DIGEST/NS-NAME-VERSION.tar.gz`. A collection
   with no consumable version answers `404`. The group does not list all
   collections (`v3/collections/` answers `404`).
4. **Downloads.** A pinned locator is served only when the current owner
   holds that version with exactly that digest under current policy. A digest
   held by another member answers `409`. Downloads go through the shared
   resolution path, so group and member review, decisions and grants are
   checked again at admission.
5. **Read-only.** A group refuses publication with `405`; publish to a
   hosted member.
6. **Proxy members.** Ownership is decided among hosted members only, so a
   remote never shadows a private collection whatever the member order. A
   collection no hosted member owns comes from the first proxy member, in
   member order or as its namespace owner names it, whose source lists it.
   That proxy answers as it does on its own (ADR 0095): its admitted list,
   details and digest-pinned artifacts, with the group's URLs and the
   group's review as well as its own. A proxy whose source cannot be read
   fails the request instead of passing the collection to a later member,
   and a namespace owned by a hosted member is never served from a proxy.

## Consequences

- Ownership is by whole collection, so two members cannot contribute
  different versions of one collection.
- Replication remains planned.
