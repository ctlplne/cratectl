# Webhooks

A tenant's administrators can have changes sent to their own services. Each
endpoint is an address with a selection of events:

```sh
cat > ci-hook.json <<'JSON'
{"upstream": {"url": "https://ci.example.com/hooks/cratectl", "networks": ["0.0.0.0/0", "::/0"], "credential_ref": "ci-hook"},
 "events": ["*.published", "release.*"],
 "repositories": ["apps"]}
JSON
cratectl --url https://REGISTRY --token-file admin.token --method PUT \
  --path /api/v1/notifications/endpoints/ci --body-file ci-hook.json --idempotency-key ci-hook-1
```

- `events` names kinds of journal records, families such as `release.*` or
  endings such as `*.published`, up to 32.
  `GET /api/v1/notifications/events` lists the kinds.
- `repositories` is optional. With it, only events about those repositories are
  sent. A release names several and is not about one of them.
- `upstream` has the same rules as a proxy's source: HTTPS, the networks that
  the address may lie in, no redirects, and a credential by reference.

The console's **Notifications** page does the same.

## Run the deliveries

```sh
cratectld worker --notifications --upstream-credentials /private/credentials.json ...
```

A worker without `--notifications` cannot deliver, and uses up the attempts of
the deliveries that it takes. Give the option to all workers or run only workers
that have it. `--delivery-concurrency` (2) sets how many deliveries run at once.
They have their own slots, so a receiver that does not answer delays no other
work.

## What a receiver gets

A POST with an `Idempotency-Key` and this body:

```json
{"id": "acme:4711:ci", "tenant": "acme", "actor": "builder", "event": "npm.version.published",
 "sequence": 4711, "time": "2026-12-25T09:30:00Z", "data": {"repository": "apps", "path": "..."}}
```

- `data` is what the audit journal recorded. Above 64 KiB it is left out and
  `data_omitted` is true. Read the record with
  `GET /api/v1/audit?after=4710&limit=1`.
- Answer with any 2xx status within ten seconds, before the work that follows.
- Transport failures, 408, 425, 429 and 5xx are tried again under the policy of
  the `events` queue. Any other answer ends the delivery as failed.
- A message can arrive twice, or after a later one. `id` stays the same when it
  is repeated, and `sequence` gives the order of the changes.

A change and its deliveries are recorded together. A request that was refused
sends nothing. `GET /api/v1/notifications/deliveries` lists the latest 200
deliveries with their state, attempts and last error.

If the events queue is full, changes are refused rather than made without
notice. See [jobs](jobs.md) for its capacity and attempts.
