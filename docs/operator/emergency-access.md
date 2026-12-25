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

## Notifying the tenant's administrators

A tenant's administrators can receive each grant at a webhook (ADR 0159):

```sh
cat > security-hook.json <<'JSON'
{"upstream": {"url": "https://hooks.example.com/cratectl", "networks": ["0.0.0.0/0", "::/0"], "credential_ref": "security-hook"},
 "events": ["identity.emergency_access"]}
JSON
cratectl --url https://REGISTRY --token-file admin.token --method PUT \
  --path /api/v1/notifications/endpoints/security --body-file security-hook.json --idempotency-key security-hook-1
```

The grant records the delivery in the same transaction. A worker run with
`cratectld worker --notifications` posts it, with the delivery key as the
`Idempotency-Key`; give the worker `--upstream-credentials` for any
`credential_ref`. Failed attempts retry under the events queue's policy.
`GET /api/v1/notifications/deliveries` shows each delivery's state. If the
events queue cannot take the notifications, the grant is refused rather than
made silently.

Endpoints can also receive `artifact.quarantined`, which is journaled when
a scan evaluation denies content (see [assessment](assessment.md)), and every
other kind of change (see [webhooks](notifications.md)).

The console's **Notifications** page, for administrators, lists the
endpoints with their events and adds, edits and removes them, and lists
each delivery with its state, attempts and last error.

