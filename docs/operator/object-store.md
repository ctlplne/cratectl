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

Garbage collection does not yet remove bucket copies.
