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

## Requiring multi-factor authentication

Set `"require_mfa": true` to accept only ID tokens whose `amr` claim
(RFC 8176) names `mfa` or at least two authentication methods. Configure
your identity provider to report `amr`; providers that omit it cannot sign
in to such a tenant.

## Passkeys

Operators can also sign in with a passkey (ADR 0143). The installation's
public URL must be https with a DNS name, which is the WebAuthn relying
party. `http://localhost` also works, for development.

1. Sign in with any reader, writer or administrator credential and open
   **Passkeys**. Name the passkey and choose **Register a passkey**. Your
   device must verify you, with a biometric or PIN, so the passkey is a
   second factor in itself.
2. Later, on the sign-in page, enter the tenant name and choose **Sign in
   with a passkey**.

A passkey signs in as the account that registered it, with that credential's
role, for at most its `max_session_seconds` (default 8 hours). Each
challenge is accepted once. An authenticator whose signature counter goes
backwards is refused, and so is a SCIM-deactivated or downgraded account.
Remove a passkey under **Passkeys** or with
`DELETE /api/v1/passkeys/{id}`. Credentials it already issued remain valid
until they expire or are revoked.

## SAML 2.0

cratectl is a SAML service provider for each tenant (ADR 0144):

- entity ID and metadata: `https://REGISTRY/auth/saml/TENANT/metadata`
- assertion consumer service (HTTP-POST): `https://REGISTRY/auth/saml/TENANT/acs`

Register those with your identity provider. Sign the response or the
assertion, send the account name as the NameID (or name an attribute), and
send group memberships as an attribute. Then, as a tenant administrator:

```bash
curl --fail -X PUT --header @/private/path/admin.header -H 'Content-Type: application/json' https://REGISTRY/api/v1/saml -d '{
  "idp_metadata_url": "https://idp.example.com/realms/corp/protocol/saml/descriptor",
  "groups_attribute": "groups", "role_mappings": {"registry-admins": "admin", "developers": "writer"},
  "max_session_seconds": 28800, "enabled": true}'
```

Users start at `https://REGISTRY/auth/saml/TENANT/login`. cratectl reads the
provider's signing certificates and redirect sign-on endpoint from its
metadata at each sign-in. It refuses a response that:

- has a signature that does not verify;
- comes from another issuer;
- is for another recipient or audience;
- is outside its validity window;
- does not answer the sign-in it started;
- was already used.

The role is the highest one mapped to the account's groups.
