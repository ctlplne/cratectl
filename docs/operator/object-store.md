# S3-compatible object storage

Store every artifact object durably in an S3-compatible bucket (ADR 0132). Local storage then serves as a verified cache.

## Configure

Write a private file (mode 0600):

```json
{"endpoint": "https://s3.example.internal", "bucket": "cratectl-objects", "region": "us-east-1",
 "prefix": "site-a/", "access_key_id": "…", "secret_access_key": "…"}
```

Start `cratectld` with `--object-store-config /private/path/object-store.json`. It refuses to start if the store is unreachable.

## Behaviour

- A publication succeeds only after the bucket confirms the object. If the store is down, publication fails and no reference appears.
- Requests are signed with SigV4 over the payload's SHA-256. Large objects upload in 64 MiB parts.
- Missing local objects are restored from the bucket and verified before they are served. A bucket copy with other bytes is refused.

## Encryption with your keys

Add an `encryption` section to seal every bucket copy (ADR 0133):

```json
"encryption": {"current_key_id": "2026-12", "key_files": {"2026-12": "/private/keys/2026-12.key", "2026-06": "/private/keys/2026-06.key"}}
```

Each key file is private and holds 64 hexadecimal characters (a 256-bit key that you generate and keep). New objects are sealed under the current key, and every listed key opens older objects. To rotate, add a new key and make it current; keep older keys listed while any object still uses them. The local cache is plaintext, so use disk encryption on the host; [data at rest](data-at-rest.md) lists every plaintext location and the requirement for each.

## Versioning and retention lock

Add `"require_versioning": true` to require bucket versioning, or `"retention": {"mode": "COMPLIANCE", "days": 30}` to place S3 Object Lock retention on every object (ADR 0134). The bucket must be created with Object Lock enabled. `cratectld` refuses to start otherwise. With versioning, a tampered or overwritten bucket copy is recovered from the newest earlier version that verifies.

## Storage tiers

Set `"storage_class": "STANDARD_IA"` (or another class your provider offers) to write bucket copies in that class. Move older local copies to the object-store tier (ADR 0136):

```bash
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' \
  -d '{"older_than_days": 30, "limit": 1000, "dry_run": true}' https://REGISTRY/api/v1/maintenance/tiering
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' -H 'Idempotency-Key: tier-2026-12' \
  -d '{"older_than_days": 30, "limit": 1000, "dry_run": false}' https://REGISTRY/api/v1/maintenance/tiering
```

A later read restores the local copy and verifies it.

Reclaiming an unreferenced object also removes its bucket copy (ADR 0135).
