# 0263. Grants for teams of the identity provider

Status: accepted. Extends ADR 0169.

## Problem

A restricted repository was open to single actors only. An organization keeps its
teams in its identity provider, which already provisions accounts and groups through
SCIM. Whoever joined or left a team had to be granted or refused access by hand in
every repository. Nobody could list who had access.

## Decision

1. A grant names one actor or one team. A team is a SCIM group, as for owner teams. Its
   name is compared in lower case, and the group need not exist yet.
2. Membership is read in the transaction that decides a request, as grants are. It is
   never copied, so no job has to run after a change of the identity provider.
3. The rights of all grants that apply to a person add up. The role of the credential
   still limits them.
4. A team's grant is stored where an actor's is, under a name that no actor can have,
   `@` and the name of the team. The database needs no change, and an older version of
   cratectl ignores such grants.
5. Every query that lists or searches by grants uses the same condition as a download.
6. Administrators and the owners of a repository can list its grants, page by page.
   Templates can give access to teams.

## Consequences

- Path selectors still name one actor. The database checks their names, so selectors
  for teams need a change of the schema.
- Groups that only appear in a sign-in through OIDC, SAML or LDAP are not kept, and
  decide roles only.
- A renamed group is another team. Its grants do not follow.
