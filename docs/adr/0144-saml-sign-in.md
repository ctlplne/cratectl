# 0144: SAML 2.0 sign-in

Status: accepted. Local macOS ARM64 evidence with stock Keycloak 26.8.3
(Temurin 21) and Playwright's stock Chromium; no Linux replay yet.

## Problem

GOAL section 9 requires integration with "OIDC/SAML and LDAP where
required for artifact-product parity" (AUTH.SAML). Many enterprises federate
only through SAML.

## Decision

1. **A maintained XML signature library.** gosaml2 and goxmldsig
   (Apache-2.0) parse responses and verify XML signatures with exclusive
   canonicalization. Hand-written canonicalization would be a security risk.
2. **Service provider per tenant.** cratectl serves SP metadata and an
   HTTP-POST assertion consumer service under `/auth/saml/TENANT/`. The
   AuthnRequest is unsigned and sent with HTTP-Redirect. Its ID travels in a
   sealed, expiring RelayState.
3. **Identity provider from metadata.** At each sign-in cratectl fetches the
   provider's metadata, confined to that URL's origin and the configured
   networks. It uses the metadata's current signing certificates and its
   redirect sign-on endpoint under the same origin.
4. **Checks beyond the library.** gosaml2 verifies the signature, issuer,
   recipient, status and the bearer confirmation's expiry. cratectl also
   refuses:
   - responses gosaml2 only warns about (audience and validity window);
   - more than one assertion;
   - an `InResponseTo` other than this sign-in's request;
   - a request ID already used.

   The actor is the NameID or a named attribute (an email's local part), and
   the role is the highest group mapping. The SECURITY DEFINER
   `saml_session_issue` issues within the provider's roles and lifetime,
   honouring SCIM account state, and the console receives the credential in
   the URL fragment.

## Consequences

SAML-only enterprises can sign operators in with role mapping from groups.
Encrypted assertions and signed AuthnRequests are not supported yet, and
the replay guard is per process.
