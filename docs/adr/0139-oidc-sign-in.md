# 0139: OpenID Connect sign-in

Status: accepted. Local macOS ARM64 evidence with stock Dex 2.46.1 (built
from its release source) and stock curl following the browser flow; no
Linux replay yet.

## Problem

GOAL section 4 requires integrating with OIDC identity providers for
cratectl's own sign-in (AUTH.OIDC). cratectl consumes identities; it is not
an identity provider (GOAL 4.1).

## Decision

1. **Provider.** A tenant administrator sets one provider at
   `/api/v1/oidc`. The settings are the issuer, client ID, the name of the
   client secret in the daemon's private credential file (never stored in
   the database), scopes, the actor and groups claims, group-to-role
   mappings, the maximum session lifetime (at most 12 hours) and the
   provider's allowed networks. Settings live in the forced-RLS table
   `oidc_providers`.
2. **Flow.** `/auth/oidc/TENANT/login` reads the provider's discovery
   document; every endpoint must lie under the issuer. It redirects to the
   authorization endpoint with state, nonce and an S256 PKCE challenge, kept
   in an AES-GCM-sealed, HttpOnly, SameSite=Lax cookie scoped to the tenant's
   sign-in path. `/auth/oidc/TENANT/callback` checks the state, exchanges the
   code with client authentication and the PKCE verifier, and verifies the ID
   token. The checks cover the signature against the provider's JWKS (RSA,
   P-256 or Ed25519), the issuer, the audience, expiry, issue time and nonce.
3. **Account and role.** The actor is the configured claim (an email's
   local part), and it must be a valid cratectl actor name. The role is the
   highest role mapped to any of the account's groups. No mapped group means
   no sign-in. A SCIM-provisioned account (ADR 0123) must be active and
   grant the role.
4. **Credential.** The SECURITY DEFINER function
   `cratectl.oidc_session_issue` mints a credential only within the enabled
   provider's roles and session lifetime. The callback redirects to the
   console with the credential in the URL fragment, which never reaches a
   server and is removed from the address at once.

## Consequences

Operators sign in with their organization's identity provider and receive
short-lived, role-bounded credentials. The login-state key is held per
process, so in a cluster a sign-in must complete on the node that started
it until the key is shared.
