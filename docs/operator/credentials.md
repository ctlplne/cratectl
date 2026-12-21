# Tenant service credentials

A tenant administrator can issue, list, rotate and revoke the tenant's service
credentials without database access. Package clients and automation use these
bearer tokens. Worker credentials stay with `cratectld provision`.

Every credential has a public ID such as `ctk_` followed by 32 hex digits. The
ID appears in listings and the audit journal. The token itself is shown once,
to the client that issued it, and is never stored, listed or journaled.

## Issue

Write the request to a file:

```json
{"actor": "ci-reader", "role": "reader", "expires_at": "2027-06-01T00:00:00Z", "description": "CI package reads"}
```

- `role` is `reader`, `writer` or `admin`.
- `expires_at` must be no more than 400 days away.
- `description` is optional, printable and at most 256 bytes.

Then issue it with an administrator token:

```bash
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --method POST --path /api/v1/credentials \
  --idempotency-key issue-ci-reader-2027 \
  --body-file ./credential-request.json --token-output ./ci-reader.token
```

`--token-output` is required. The CLI creates the file with private
permissions and refuses to replace an existing file. It prints the response
with the token replaced by a notice. Retrying with the same idempotency key
returns the original metadata without a token. If that output file was lost,
revoke the credential and issue a new one.

## List

```bash
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --path '/api/v1/credentials?limit=100'
```

Each entry shows the ID, actor, role, description, creator, creation time,
expiry and revocation. Follow `next` with `after=ID` for the next page.
Expired and revoked credentials stay listed for audit.

The console's **Credentials** page shows the same list to administrators.

## Revoke

```bash
echo '{"grace_seconds": 0}' > ./revoke.json
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --method POST --path /api/v1/credentials/ctk_.../revoke \
  --idempotency-key revoke-ci-reader-1 --body-file ./revoke.json
```

Revocation is immediate: the next request with that token fails from every
client. LFS upload grants, upload sessions and pagination cursors sealed with
that token stop working too. A response that is already streaming finishes.

With `grace_seconds` (up to 86,400) the credential keeps working until then and
expires. The console's **Revoke** dialog offers both.

Two requests are refused with `409 credential_protected`:

- revoking your own credential at once (use a grace period, or another admin);
- revoking or shortening the tenant's last active admin credential.

The operator can still revoke any credential with `cratectld revoke`.

## Rotate

```bash
echo '{"expires_at": "2027-12-01T00:00:00Z", "grace_seconds": 3600}' > ./rotate.json
cratectl --url https://cratectl.example.test --token-file ./admin.token \
  --method POST --path /api/v1/credentials/ctk_.../rotate \
  --idempotency-key rotate-ci-reader-1 --body-file ./rotate.json \
  --token-output ./ci-reader-next.token
```

Rotation issues a replacement with the same actor, role and description, and
revokes the old credential in the same transaction. With `grace_seconds`, the
old credential instead expires after that period, so deployments can switch to
the new token first. Only active credentials can be rotated.

## Recover after losing the rotation response

Use a separate tenant administrator for this recovery. A grace period
allows the original client to keep working until its shortened expiry.
With immediate revocation, client access resumes once a new credential
is deployed.

1. Repeat the original rotation with the same administrator, credential
   ID, idempotency key and byte-for-byte request body. Choose a fresh
   path for `--token-output`. If the first rotation committed, the CLI
   returns the replacement ID without writing a token. A restart preserves
   that result. If the request had never committed, a successful retry
   can deliver the replacement token to the new file.
2. If you have the replacement token, verify it against the intended
   repository. If the replacement ID is known but its token is lost,
   revoke that ID immediately and issue a fresh credential for the same
   actor and role using a new key. Check the credential listing for the
   current revocation states.
3. Write a new private client configuration referring to the new token
   file and trusted CA. Test it before switching the deployed
   configuration. For a file-based deployment, stage the new configuration
   in the same directory and replace the active file with a rename.
4. Confirm a read through the deployed configuration. Revoke the original
   credential if it still has time left in its grace period. Confirm that
   the old configuration is refused and the new one still works.

Keep the original request and its key until the deployment is confirmed.
Record the public IDs in the change history. Keep token files out of logs
and evidence bundles.

## Audit

Issue, revoke and rotate are journaled as `identity.issued`,
`identity.revoked` and `identity.rotated` with the credential ID, actor, role
and expiry. Neither the journal nor any response other than issue and rotate
contains a token or its hash.

## Permissions

Only administrators can use these endpoints. Readers and writers get `403`.
Another tenant's credential IDs behave as missing (`404`).
