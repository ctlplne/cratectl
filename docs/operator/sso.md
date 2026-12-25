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

In Keycloak, add the **Authentication Method Reference (AMR)** mapper to
cratectl's client, and set an authentication reference on each step of the
browser flow, for example `pwd` on the username and password form and
`otp` on the OTP form. Keycloak reports the references of the steps the
account completed, so an account that also answered the OTP form gets
`["pwd","otp"]` and can sign in, and a password-only account gets
`["pwd"]` and is refused.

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
An administrator sees every account's passkeys there, 100 on a page, ordered by
account. Remove a passkey under **Passkeys** or with
`DELETE /api/v1/passkeys/{id}`. Sessions it already opened continue: end them
as below.

## End sessions

Disabling a provider, removing a role mapping or removing a passkey stops new
sign-ins. Open sessions keep their role until they expire. After a lost
device, a compromised provider or a role change, end them:

```bash
echo '{"source": "passkey", "actor": "pat"}' > ./sessions.json
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --method POST --path /api/v1/credentials/sessions/revoke \
  --idempotency-key lost-laptop-pat-1 --body-file ./sessions.json
```

The console offers the same under **Credentials**, **End sign-in sessions**.

`source` is `oidc`, `saml` or `passkey`. Leave out either field to select all.
The answer counts the sessions `revoked` and `kept`: your own session and the
last active administrator are kept. When `more` is true, call again with a new
key. Service credentials are not affected, unless an administrator account
named `oidc`, `saml` or `passkey` issued them
([ADR 0238](../adr/0238-end-sign-in-sessions.md)).

A SCIM deactivation or downgrade ends the account's sessions by itself.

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

The role is the highest one mapped to the account's groups. An identity
provider that names subjects with transient NameIDs, as SimpleSAMLphp does by
default, needs `"actor_attribute"` naming the attribute that holds the account
name (for example `uid`).

When tenants share a provider, configure the group mappings separately
for each tenant. A group mapped in one tenant grants no role in the other.
Check each tenant's sign-in URL using a fresh browser profile and an
account with a known group. An account with no mapped group gets HTTP
403. After restarting the service, check both the expected console role
and a refusal again. The mappings persist in PostgreSQL. Supply the
service provider key and certificate again on startup when a tenant
requires encrypted assertions.

### Encrypted assertions

To have identity providers encrypt assertions to cratectl, start the service
with your own RSA key (2048 bits or more, in a private file) and its
certificate:

```sh
cratectld serve --config /private/path/runtime.json \
  --saml-encryption-key /private/path/saml-sp.key --saml-encryption-certificate /private/path/saml-sp.crt
```

Every tenant's SP metadata then publishes the certificate with `use="encryption"`.
Configure the identity provider to encrypt with AES-GCM (or AES-CBC) and RSA-OAEP
with SHA-1 for both the digest and the mask function; in Keycloak, set the
client's encryption algorithm to `http://www.w3.org/2009/xmlenc11#aes256-gcm`, its
key algorithm to `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` and its digest
method to `http://www.w3.org/2000/09/xmldsig#sha1`. cratectl refuses RSA PKCS#1 v1.5
key transport, Triple DES and OAEP with other hashes. Add
`"require_encrypted_assertions": true` to a tenant's SAML settings to refuse any
plaintext assertion; it is refused with `409 saml_encryption_unavailable` while the
service has no encryption key. Replace the key and certificate before the
certificate expires, and update the identity provider.
