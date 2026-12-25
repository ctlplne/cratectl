# The management API

Every installation describes its own management API:

```bash
curl --fail --header @/private/admin.header https://REGISTRY/api/v1/openapi.yaml
```

This is the OpenAPI 3.1 document of the running version. Any credential of the
installation may read it. The server answers only what it describes: another
path gets 404, and another method 405 with the methods in `Allow`.

A refusal is JSON with a `code` for programs and an `action` for people:

```json
{"error": {"code": "not_found", "action": "Check the repository and package coordinate."}}
```

## Send a change again safely

Send an `Idempotency-Key` of 8 to 128 characters with every change, and keep it
until you have the answer. When a request times out or a connection breaks, send
the same bytes with the same key again:

- If the change was made, you get its first answer with
  `Idempotent-Replayed: true`, and nothing changes. This also works on another
  node and after a restart.
- If it was not made, it is made now.

```bash
curl --fail --request PUT --header @/private/admin.header \
  --header 'Idempotency-Key: label-team-a-1' --header 'Content-Type: application/json' \
  --data '{"labels": {"team": "a"}}' https://REGISTRY/api/v1/repositories/apps/labels
```

`cratectl --idempotency-key`, the console, the Go client and the agents send
keys in the same way.

The key belongs to the credential's actor. Use a new one for each change: a key
that comes with other bytes is refused with 409 `idempotency_key_reused`, and
nothing changes. A refused request leaves its key free. An answer is shown only
while the actor may still make the change.

Some changes require a key and answer 400 `idempotency_key_required` without
one. A few operations take none: previews and the audit of an object store,
which change nothing; the start of a passkey registration and the token exchange
of a workload, whose secrets are never stored; and the protocol between
replicas, which has its own digests and lease. The description lists the key
where an operation takes it.

Package clients need no key. Publication is repeatable through the digests and
coordinates of each format.

See also [lists and pages](management-lists.md).
