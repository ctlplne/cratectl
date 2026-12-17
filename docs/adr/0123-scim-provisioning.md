# 0123: Provision cratectl accounts through SCIM 2.0

Status: accepted. Local macOS ARM64 evidence with stock scim2-cli 0.8.0 (its
scim2-tester 0.6.6 conformance check) and curl; no Linux replay yet.

## Problem

GOAL section 4 and AUTH.SCIM require accepting SCIM provisioning for cratectl
accounts from a customer's identity provider. Deprovisioning must take
effect on the credentials an account holds. cratectl is not an identity
provider and does not manage external credentials (GOAL 4.1).

## Decision

1. **Endpoint.** `/scim/v2` serves RFC 7644 `ServiceProviderConfig`,
   `ResourceTypes`, `Schemas`, `Users`, `Groups` and `/.search`, with
   filters (eq, ne, co, sw, ew, pr on one attribute), attribute selection,
   pagination and PATCH. It authenticates the tenant's administrator service
   credential as a bearer token. Bulk, sort, ETags and password changes are
   not offered, and the service-provider configuration says so.
2. **Model.** A User is an account named by `userName`, with `displayName`,
   `active` and `externalId`. A Group has a unique `displayName` and member
   account IDs. Unknown and read-only attributes are ignored, as RFC 7643
   requires. Resources live in the tenant table `scim_resources` under
   forced row-level security, and every change is journaled.
3. **Roles.** Administrators map group names to reader, writer or admin at
   `/api/v1/scim/roles`. An account's role is the highest role mapped to any
   of its groups. A deactivated or ungrouped account has no role.
4. **Effect on credentials.** An account whose `userName` is a valid
   cratectl actor governs that actor's credentials. After every account,
   group or mapping change, the SECURITY DEFINER function
   `cratectl.scim_revoke_actor` revokes the actor's credentials above the
   account's role, and deleting the account revokes all of them. Credential
   issuance refuses a role above the account's role. The provisioning
   credential itself is never revoked.
5. **Boundary.** cratectl stores no passwords for provisioned accounts and
   issues no external credentials. Sign-in remains through cratectl service
   tokens or the tenant directory.

6. **Provisioning credentials.** An administrator can issue a credential
   with role `provisioner` (`POST /api/v1/credentials`) for an identity
   provider's connector. It authenticates at `/scim/v2` alone:
   - `cratectl.authenticate` refuses it everywhere else, so it cannot reach
     repositories, management APIs (role mappings and credentials
     included) or registry protocols;
   - only `cratectl.authenticate_provisioner` accepts it, both when a SCIM
     request arrives and inside every transaction;
   - deprovisioning (`scim_revoke_actor`) accepts it, and never revokes the
     provisioning credential itself.

   Accounts that SCIM manages are never issued provisioning credentials.
   Rotation and revocation work as for any credential.

## Consequences

An identity provider can deprovision a person's cratectl access in one
request. A cratectl credential for an actor that SCIM does not manage keeps
its current behavior. The connector holds a provisioning credential, not a
tenant administrator's: it can change accounts and groups but not what
roles groups map to.
