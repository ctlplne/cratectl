# 0143: Passkeys and multi-factor sign-in

Status: accepted. Local macOS ARM64 evidence with Playwright's stock
Chromium and a CTAP2 virtual authenticator, and with stock Dex; no Linux
replay yet.

## Problem

GOAL section 9 requires "MFA/passkey options where applicable" for
cratectl's own access (AUTH.MFA, AUTH.PASSKEY). Console sign-in relied on
pasted credentials or an OIDC identity provider.

## Decision

1. **Passkeys.** A signed-in reader, writer or administrator registers a
   WebAuthn passkey: a discoverable credential with `userVerification:
   required` and `attestation: none`. The relying party ID is the public
   URL's host. IP addresses are refused, as WebAuthn requires. The server
   checks:
   - the client data's type, challenge and origin;
   - the authenticator data's RP ID hash, user-presence and user-verified
     flags, and credential ID;
   - that the COSE key is ES256, EdDSA or RS256.

   The key, its algorithm and its counter are stored in the forced-RLS
   `passkeys` table with the registering credential's actor and role.
2. **Sign-in.** `/auth/passkey/TENANT/options` issues a challenge in sealed
   state. `/assert` accepts that challenge once and verifies the assertion's
   signature (in `internal/crypto`), user verification and RP. The SECURITY
   DEFINER `passkey_session_issue` then refuses an authenticator counter
   that did not advance. It mints a credential with the passkey's role for
   at most its session lifetime. A SCIM-provisioned account must still be
   active and grant the role.
3. **MFA.** Required user verification makes every passkey sign-in
   multi-factor: the device and the user's biometric or PIN. For federated
   sign-in, `require_mfa` on the OIDC provider refuses ID tokens whose
   `amr` (RFC 8176) names neither `mfa` nor two methods.
4. **Console.** The sign-in page offers passkey sign-in beside single
   sign-on. A **Passkeys** page registers, lists and removes them. The
   console handles only public WebAuthn responses.

## Consequences

Operators can sign in without pasting secrets, with phishing-resistant,
origin-bound credentials. Removing a passkey does not revoke credentials it
already issued; revoke those separately. The replay guard is per process,
so a clustered deployment should route a ceremony to one node until shared
state replaces it. Attestation of authenticator models is not verified.
