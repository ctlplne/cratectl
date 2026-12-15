# Emergency access

When normal sign-in is unavailable (for example during an identity-provider
outage), the installation owner can issue a short-lived tenant administrator
credential. It needs the database owner connection, which is the explicit
installation authority, a named operator, a reason and a deadline:

```sh
CRATECTL_OWNER_DSN=... cratectld emergency-access --tenant acme --operator oncall \
  --reason "identity provider outage INC-4711" --expires-in 30m --token-file /private/emergency.token
```

The credential is an administrator named `emergency-OPERATOR` that expires
within at most four hours. Each grant is recorded separately from ordinary
credentials and journaled as `identity.emergency_access` with the operator,
reason and expiry. The tenant's administrators review grants with
`GET /api/v1/emergency-access` and can end one early with
`POST /api/v1/credentials/ID/revoke`. Provider staff never receive silent
access: every exceptional access leaves this record in the tenant.
