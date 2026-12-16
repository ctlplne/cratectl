# Single sign-on (OpenID Connect)

Operators sign in to the console with your identity provider (ADR 0139).

## Configure

1. Register cratectl as a confidential client with the redirect URI `https://REGISTRY/auth/oidc/TENANT/callback`.
2. Put the client secret in the daemon's private upstream credential file under a name such as `idp-client`, with the issuer as its allowed URL.
3. As a tenant administrator:

```bash
curl --fail -X PUT --header @/private/path/admin.header -H 'Content-Type: application/json' https://REGISTRY/api/v1/oidc -d '{
  "issuer": "https://idp.example.com", "client_id": "cratectl", "client_secret_ref": "idp-client",
  "scopes": ["profile", "email", "groups"], "actor_claim": "email", "groups_claim": "groups",
  "role_mappings": {"registry-admins": "admin", "developers": "writer"}, "max_session_seconds": 28800, "enabled": true}'
```

## Sign in

On the console's sign-in page, enter the tenant name and choose **Sign in with single sign-on**. The account's role is the highest role mapped to any of its groups. Accounts in no mapped group, and deactivated SCIM accounts, cannot sign in. Credentials expire after `max_session_seconds`.
