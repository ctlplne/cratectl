# S3-compatible object storage

Store every artifact object durably in an S3-compatible bucket (ADR 0132). Local storage then serves as a verified cache.

## Configure

Write a private file (mode 0600):

```json
{"endpoint": "https://s3.example.internal", "bucket": "cratectl-objects", "region": "us-east-1",
 "prefix": "site-a/", "access_key_id": "…", "secret_access_key": "…"}
```

Start `cratectld serve` with `--object-store-config /private/path/object-store.json`, and give every `cratectld worker` the same file. Workers reclaim unreferenced bytes; without the object store they would remove only the local copies and leave the bucket copies (DEFECT.0207). Both refuse to start if the store is unreachable.

## Behaviour

- A publication succeeds only after the bucket confirms the object. If the store is down, publication fails and no reference appears.
- Requests are signed with SigV4 over the payload's SHA-256. Large objects upload in 64 MiB parts.
- Missing local objects are restored from the bucket and verified before they are served. A bucket copy with other bytes is refused.
- A server that was killed can leave an unfinished upload in the bucket. Every server looks for them when it starts and every six hours, and gives up those of cratectl that are older than 48 hours (ADR 0268). The credential needs `s3:ListBucketMultipartUploads` and `s3:AbortMultipartUpload` for that.

## Encryption with your keys

Add an `encryption` section to seal every bucket copy (ADR 0133):

```json
"encryption": {"current_key_id": "2026-12", "key_files": {"2026-12": "/private/keys/2026-12.key", "2026-06": "/private/keys/2026-06.key"}}
```

Each key file is private and holds 64 hexadecimal characters (a 256-bit key that you generate and keep). New objects are sealed under the current key, and every listed key opens older objects. To rotate, add a new key and make it current; keep older keys listed while any object still uses them. If one is missing, the objects under it answer `503 encryption_key_missing`, and the server's log names the key. They are not damaged: add the key and restart. The local cache is plaintext, so use disk encryption on the host; [data at rest](data-at-rest.md) lists every plaintext location and the requirement for each.

### Keys held by a key management service

Instead of plaintext key files, keys can be wrapped by your AWS KMS-compatible key management service and unwrapped through it each time `cratectld serve` starts (ADR 0185). Generate a key inside the service, keeping only its ciphertext. The encryption context must name the key ID:

```sh
aws kms generate-data-key-without-plaintext --key-id alias/cratectl --key-spec AES_256 \
  --encryption-context cratectl-key-id=2027-01 --query CiphertextBlob --output text > /private/keys/2027-01.wrapped
```

To move an existing key file into the service, convert its hexadecimal key to raw bytes, wrap it, then destroy both plaintext copies:

```sh
xxd -r -p /private/keys/2026-12.key > /private/keys/2026-12.bin
aws kms encrypt --key-id alias/cratectl --plaintext fileb:///private/keys/2026-12.bin \
  --encryption-context cratectl-key-id=2026-12 --query CiphertextBlob --output text > /private/keys/2026-12.wrapped
```

Then name the service and the wrapped key files:

```json
"encryption": {"current_key_id": "2027-01",
  "kms": {"endpoint": "https://kms.eu-west-1.amazonaws.com", "region": "eu-west-1", "key_id": "arn:aws:kms:eu-west-1:111122223333:key/…",
          "access_key_id": "…", "secret_access_key": "…"},
  "wrapped_key_files": {"2027-01": "/private/keys/2027-01.wrapped", "2026-12": "/private/keys/2026-12.wrapped"}}
```

The credentials need only `kms:Decrypt` on the wrapping key. `key_id` is that key's ID, ARN or alias; cratectl refuses ciphertexts under any other key. Wrapped key files and key files can be combined, but not under the same key ID. If any key fails to unwrap (the key is disabled, the permission is revoked, or a ciphertext belongs to another key ID), cratectld does not start, and its error names the key ID and the service's exception. Running daemons keep their keys until they restart.

## Versioning and retention lock

Add `"require_versioning": true` to require bucket versioning, or `"retention": {"mode": "COMPLIANCE", "days": 30}` to place S3 Object Lock retention on every object (ADR 0134). The bucket must be created with Object Lock enabled. `cratectld` refuses to start otherwise. With versioning, a tampered or overwritten bucket copy is recovered from the newest earlier version that verifies.

## Storage tiers

Set `"storage_class": "STANDARD_IA"` (or another class your provider offers) to write bucket copies in that class. The choice holds for copies that are written afterwards; use the provider's lifecycle rules to move earlier ones. Choose a class that answers at once. cratectl does not ask a provider to restore an archived object. Move older local copies to the object-store tier (ADR 0136):

```bash
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' \
  -d '{"older_than_days": 30, "limit": 1000, "dry_run": true}' https://REGISTRY/api/v1/maintenance/tiering
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' -H 'Idempotency-Key: tier-2026-12' \
  -d '{"older_than_days": 30, "limit": 1000, "dry_run": false}' https://REGISTRY/api/v1/maintenance/tiering
```

A later read restores the local copy and verifies it. A server whose disk runs short removes the oldest copies by itself; see [disk space](disk-space.md).

To tier on a schedule, set the tenant's tier schedule; workers with `--object-store-config` run it as the administrator who set it, and disable it if that administrator's credential no longer works (ADR 0191):

```bash
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' -H 'Idempotency-Key: tier-schedule-1' -X PUT \
  -d '{"older_than_days": 30, "limit": 1000, "interval_seconds": 86400, "enabled": true, "expected_revision": 0}' https://REGISTRY/api/v1/maintenance/tier-schedule
```

`GET` on the same path shows the schedule's last run: what it moved, what it kept and any error.

To free the local copies of an archived repository, name it. Its bytes then move whatever their age, except those an unarchived repository also references (ADR 0187):

```bash
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' -H 'Idempotency-Key: tier-web-1' \
  -d '{"repository": "web", "older_than_days": 0, "limit": 1000, "dry_run": false}' https://REGISTRY/api/v1/maintenance/tiering
```

A repository that is not archived answers `409 repository_not_archived`. Repeat the request until it moves nothing.

Reclaiming an unreferenced object also removes its bucket copy (ADR 0135).

## Auditing and repairing bucket copies

An administrator audits the bucket page by page; each page reports copies that are `missing` or `mismatched` (another size), and `next` resumes after it (ADR 0189):

```bash
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' \
  -d '{"limit": 1000}' https://REGISTRY/api/v1/maintenance/object-store/audit
curl --fail --header @/private/path/admin.header -H 'Content-Type: application/json' -H 'Idempotency-Key: bucket-repair-1' \
  -d '{"digests": ["DIGEST", "..."], "dry_run": false}' https://REGISTRY/api/v1/maintenance/object-store/repair
```

Repair restores each listed copy from the local copy after hashing it. A corrupt local copy (`local_copy_corrupt`) is never uploaded, and an object without a local copy (`no_local_copy`) needs another source, such as a replica. After adding an object store to an existing installation, audit and repair to upload the objects stored before it.
