# 0238. End the sessions that sign-in opened

Status: accepted. Extends ADR 0092, 0143 and 0144.

## Problem

Single sign-on, SAML and passkeys each open a session: a credential with the
account's role and an expiry of at most twelve hours. Disabling the provider
or removing the passkey stopped new sign-ins only. An administrator with a
stolen device or a compromised provider had to find and revoke each open
session in the credential list.

## Decision

1. `POST /api/v1/credentials/sessions/revoke` ends every active session, or
   those of one sign-in method, one account or both, in one transaction with
   one journal record.
2. A session is a credential recorded as issued by its sign-in method and
   described with it. Service credentials, workload credentials and emergency
   access do not match, with the exception under Consequences.
3. The caller's own session and the last active administrator are kept and
   counted, as the single revocation already keeps them. So the caller is
   never locked out in the middle of an incident.
4. A change of trust does not end sessions by itself. A corrected role mapping
   or a provider's short maintenance would otherwise sign everybody out. SCIM
   deactivation and downgrade do end them, because they name an account.

## Consequences

One call ends at most 1,000 sessions and says when others remain. The console
offers the action to administrators. No schema change is needed.

The credential table has no separate column for its kind. A service credential
is therefore selected too if an administrator whose account is named `oidc`,
`saml` or `passkey` issued it with a description that begins with that name
and a space. Do not name an administrator after a sign-in method.
