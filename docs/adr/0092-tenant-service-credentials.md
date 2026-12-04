# 0092: Tenant-administered service credentials: issue, list, rotate, revoke

Status: accepted. AUTH.REVOCATION and AUTH.ROTATION for cratectl-issued
service tokens. API and CLI issue, list, rotate and revoke; the console lists
and revokes. Local macOS ARM64 evidence; Linux replay pending.

## Problem

Native package clients and automation authenticate with cratectl-issued
bearer tokens. Until now only the database owner could provision or revoke
them, with `cratectld provision` and `cratectld revoke`. A tenant
administrator could not see which credentials exist, rotate one, or revoke a
leaked one without operator access to the database.

GOAL section 4.1 keeps this in scope: cratectl's own service-token expiry,
rotation and revocation. It excludes rotating or revoking credentials held
in other systems.

## Decision

1. **Storage.** Tokens stay in `cratectl_private.tokens`, which the runtime
   role cannot read. Only the SHA-256 of a token is stored. Migration 21
   adds:
   - a random public `id` (`ctk_` followed by 32 hex digits);
   - `created_at`, `created_by` and a bounded `description`;
   - `revoked_at` and `revoked_by`.

   Existing tokens get a random ID too, never one derived from their hash.
   Migration 21 is appended only after schema 20 was whole-campaign accepted
   (source `5a76052`), which is now the schema-20 upgrade baseline.
2. **Access path.** The runtime role reaches tokens only through four
   `SECURITY DEFINER` functions: list, issue, revoke and rotate. Each takes
   the caller's credential hash and acts only when that hash is an active
   admin token of the transaction's tenant. Every result and change is
   confined to that tenant; another tenant's token ID behaves as absent.
3. **Issue.** `POST /api/v1/credentials` takes an actor, a role (`reader`,
   `writer` or `admin`), an expiry no more than 400 days away and a
   description.
   - The server generates a 32-byte token and returns it once.
   - The mutation journal records the credential's ID, actor, role and
     expiry, never the token. An idempotent replay returns the same metadata
     with `token: null`.
   - Worker credentials stay with `cratectld provision`.
4. **List.** `GET /api/v1/credentials` returns the tenant's credentials with
   their ID, actor, role, description, creator, expiry and revocation state.
   It is paged by ID and never returns a token or its hash.
5. **Revoke.** `POST /api/v1/credentials/{id}/revoke` revokes at once and is
   idempotent. With `grace_seconds` (at most 86,400) it only shortens the
   expiry to that instant. It is journaled as `identity.revoked`. Two cases
   are refused with 409 so a tenant cannot lock itself out:
   - a credential revoking itself at once (a grace period is allowed);
   - revoking or shortening the last active admin credential.

   `cratectld revoke` remains the operator path.
6. **Rotate.** `POST /api/v1/credentials/{id}/rotate` issues a replacement
   with the same actor and role and a new expiry, and returns it once. The
   old credential is revoked, or with `grace_seconds` (at most 86,400) its
   expiry is shortened to that instant so deployments can switch over. Both
   happen in one transaction, journaled as `identity.rotated`. Only an
   active, unexpired reader, writer or admin credential can be rotated; a
   credential cannot rotate itself without a grace period.
7. **Effect.** Every request already re-authenticates its credential hash
   inside the transaction that reads or writes data. Revocation therefore
   applies to the next request from any client, and to anything sealed
   with that credential: LFS grants, upload sessions, pagination cursors
   and worker leases. A response that is already streaming finishes.
8. **Least privilege.** Only admins manage credentials. Readers and writers
   get 403 from every credential endpoint.
9. **Token handling.** A token appears only in the issue or rotate response
   body. The CLI requires `--token-output`, writes the token to a new
   private file and prints the response with the token replaced. The console
   never receives a token: it lists and revokes, and points to the CLI to
   issue or rotate.

## Consequences

- Lost tokens cannot be recovered, only rotated or revoked and reissued.
- Expired and revoked credentials remain listed for audit. Retention of
  credential records follows the tenant's journal.
- Browser sessions, OIDC/SAML/LDAP identities, SCIM and MFA remain separate
  rows.
