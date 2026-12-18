# 0132: S3-compatible object storage

Status: accepted. Local macOS ARM64 evidence with stock Versity Gateway
1.12.0 (an S3-compatible server) and stock curl; no Linux replay yet.

## Problem

GOAL sections 6 and 7 require S3-compatible object storage for production
artifact bytes, and durable storage confirmed before references are
published (STORE.S3).

## Decision

1. **Durability.** With `--object-store-config` (a private JSON file naming
   the endpoint, bucket, region, optional prefix and credentials), every
   object is stored at `PREFIX/TENANT/sha256/XX/DIGEST` in the bucket. `Put`
   returns only after the bucket confirms the object at the expected size,
   and only then can its reference be published. With the store down,
   publication fails and nothing is published.
2. **Integrity.** Requests are signed with AWS Signature Version 4 over the
   payload's SHA-256, which the store verifies. Single uploads also carry
   `x-amz-checksum-sha256`. Objects above the part size (64 MiB by default)
   go up in parts, each signed over its own SHA-256.
3. **Local cache.** The local filesystem remains a verified cache. A missing
   local object is copied back from the bucket through the same staged,
   digest- and size-checked `Put` before it is served. A bucket copy with
   other bytes is refused and never served.
4. **Credentials.** Credentials come only from the private configuration
   file and never enter repository configuration or logs. Plain HTTP is
   accepted only for loopback endpoints.

## Consequences

Objects survive the loss of local disks. Bucket versioning, retention lock,
encryption and customer-managed keys build on this store (ADR 0133 onward).
CAS reclamation removes unreferenced bucket copies (ADR 0135), and bucket
copies are audited and repaired from verified local copies (ADR 0189).
