# 0133: Encrypt object store copies with customer-managed keys

Status: accepted. Local macOS ARM64 evidence with stock Versity Gateway
1.12.0 and stock curl; no Linux replay yet.

## Problem

GOAL section 7 requires encryption at rest and customer-managed key
integration (STORE.ENCRYPTION, STORE.CUSTOMER-KEYS). Buckets are often
operated by other teams or providers, so they should never hold artifact
plaintext.

## Decision

1. **Envelope.** Each bucket copy is sealed before upload. A random 256-bit
   data key encrypts the object in 64 KiB AES-256-GCM chunks. Each chunk
   nonce binds the chunk's position and whether it is the last, so
   truncation, reordering and extension fail authentication. The data key is
   wrapped with AES-256-GCM under a named key-encryption key, and the wrap
   authenticates the header.
2. **Customer-managed keys.** Key-encryption keys are 256-bit keys that the
   customer supplies as private files, named in the object store
   configuration (`encryption.current_key_id`, `encryption.key_files`).
   cratectl never generates, stores or exports them. New objects are sealed
   under the current key, and any listed key opens older objects, so keys
   rotate without rewriting the bucket.
3. **Verification.** Restoring a lost local copy opens the envelope, then
   verifies the plaintext's SHA-256 and size through the same staged `Put`.
   A wrong key, a missing key or tampered ciphertext is refused, and nothing
   is served.
4. **Scope.** The local filesystem cache stores plaintext. Protect it with
   operating-system disk encryption, as do PostgreSQL's data and cratectl's
   private files; the operator guide `data-at-rest.md` lists each location
   and the requirement. Keys may instead be held by an AWS KMS-compatible
   key management service and unwrapped through it at startup (ADR 0185).

## Consequences

Bucket operators never see artifact bytes. Losing every listed key makes
the bucket copies unrecoverable, so customers must keep their keys.
