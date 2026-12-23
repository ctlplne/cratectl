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

5. **Encrypted assertions.** The operator may give `cratectld serve` an RSA
   key of 2048–8192 bits and its certificate (`--saml-encryption-key`,
   `--saml-encryption-certificate`). cratectl loads them through
   `internal/crypto`, checks that the certificate names the key and is
   current, and never issues certificates. Every tenant's SP metadata then
   publishes the certificate for encryption, and gosaml2 decrypts an
   `EncryptedAssertion` with the key before the checks above. Before
   decrypting, cratectl reads the response's algorithms and refuses RSA
   PKCS#1 v1.5 key transport, Triple DES and any data encryption but AES-GCM
   or AES-CBC. It also refuses RSA-OAEP whose digest or mask function is not
   SHA-1, because gosaml2 v0.12.0 applies one hash to both and recognizes no
   standard SHA-2 digest URI. A failed decryption gets the same answer as a
   bad signature. `require_encrypted_assertions` refuses any response with a
   plaintext assertion; setting it needs the key (`409
   saml_encryption_unavailable` otherwise).

## Consequences

SAML-only enterprises can sign operators in with role mapping from groups,
with assertions encrypted to cratectl when the identity provider supports
RSA-OAEP with SHA-1. Two identity provider products are exercised with
stock Chromium: Keycloak 26.8.3, and SimpleSAMLphp 2.5.6, whose default
encryption cratectl admits and whose transient NameIDs need
`actor_attribute` (`uid`). Signed AuthnRequests
are not supported yet, and one SP encryption key serves every tenant.

A used request ID was first remembered by one process. Since ADR 0146 it is
spent in the database, so every server of an installation refuses it, also
after a restart.
