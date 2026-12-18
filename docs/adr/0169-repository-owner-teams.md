# 0169: Repository owner teams

Status: accepted. Local macOS ARM64 evidence with the stock SCIM client,
stock curl and real PostgreSQL; no Linux replay yet. Migration 22, not yet
accepted, gains the `repository_owner_teams` table, with forced RLS like
every tenant table.

## Problem

Repository ownership delegated a repository's grants, review policy and
labels to named actors. Organizations delegate to teams, and their
identity providers already maintain those teams. SCIM provisioning
(ADR 0123) stores the provider's groups and members, but ownership could
not name them, so every membership change needed an administrator to edit
owner lists.

## Decision

1. **Teams are SCIM groups.** A repository's owner teams are group names,
   stored in lowercase and matched against the SCIM group's lowercase
   display name. A team that no group yet has is allowed; it grants nothing
   until the group exists.
2. **Ownership through membership.** An actor owns a repository if it is a
   named owner, or if its SCIM user account is active and a member of an
   owner team's group. The check reads the current SCIM state in the same
   transaction as the change it authorizes, so removal from a group,
   deactivation or deletion takes effect at the next request.
3. **No extra access.** As for named owners, team ownership adds no content
   access and no role. Removing an account from an owner team does not
   affect its credentials. Credentials follow the SCIM role mappings
   (ADR 0123).
4. **Administration.** Only administrators set owner teams, through `teams`
   on `PUT .../owners`. Omitting `teams` leaves them unchanged. Each
   change is journaled as `repository.owner_teams.changed`, and a
   repository holds at most 32 teams.

## Consequences

- Directory (LDAP) and OIDC group claims are not team sources. Teams follow
  only SCIM-provisioned groups, whose membership cratectl stores.
- Grants still name actors; teams own repositories but are not grant
  principals.
