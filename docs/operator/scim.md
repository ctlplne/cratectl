# SCIM provisioning

cratectl accepts SCIM 2.0 provisioning of its own accounts (ADR 0123).

## Connect an identity provider

- **SCIM base URL:** `https://REGISTRY/scim/v2`
- **Authentication:** bearer token. Use an administrator service credential of the tenant, issued for the provisioning connector.
- **Supported:** Users and Groups, PATCH, filters on one attribute, and `attributes`/`excludedAttributes`. Bulk, sort and ETags are not supported.

## Map groups to roles

```bash
curl -X PUT https://REGISTRY/api/v1/scim/roles \
  -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"mappings":{"Engineering":"writer","Release Managers":"admin"}}'
```

Group names are matched case-insensitively. An account's role is the highest role mapped to any of its groups.

## What provisioning changes

An account whose `userName` is a valid cratectl actor (lowercase letter first; letters, digits and hyphens, at most 63 characters) governs that actor's cratectl credentials:

| Identity provider action | Effect in cratectl |
| --- | --- |
| Set `active` to false | Every credential of the actor is revoked at once. New credentials are refused. |
| Remove the account from a group, or lower a group's mapping | Credentials above the remaining role are revoked. |
| Delete the account | Every credential of the actor is revoked, and the account leaves its groups. |
| Issue a credential above the account's role | Refused with `credential_account_role`. |

The credential the connector uses is never revoked by its own requests.
