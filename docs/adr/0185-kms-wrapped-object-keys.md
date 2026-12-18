# 0185: Unwrap object keys through an external key management service

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, real
cratectld processes, stock local-kms 3.11.7 (an AWS KMS-compatible
service), stock AWS CLI 1.46.3 and stock Versity Gateway 1.12.0. No Linux
replay yet; AWS KMS itself has not been exercised.

## Problem

ADR 0133 seals every bucket copy under customer-managed key-encryption keys,
but the keys had to be plaintext files on the cratectl host. Customers who
manage keys in a key management service could not use it: anyone who read
the host's key files could open the bucket, the service could not audit or
revoke cratectl's use of the keys, and each rotation meant copying a new
plaintext key to every host. GOAL section 7 requires customer-managed key
integration (STORE.CUSTOMER-KEYS).

## Decision

1. **Wrapped keys.** A key-encryption key may be configured as a wrapped
   key file instead of a key file (`encryption.wrapped_key_files`). The file
   holds the base64 ciphertext of the 256-bit key, wrapped by the
   customer's service. The service can generate the key and return only its
   ciphertext (`aws kms generate-data-key-without-plaintext`), or an existing
   key file can be wrapped (`aws kms encrypt`) to migrate it.
2. **Unwrap at startup.** `cratectld serve` asks the service to decrypt each
   wrapped key once when it starts, through the AWS KMS `Decrypt` API signed
   with SigV4 (`encryption.kms`: endpoint, region, credentials and the
   wrapping key). The plaintext keys exist only in cratectld's memory, and
   the keyring then works exactly as in ADR 0133. A key file and a wrapped
   key file cannot share a key ID.
3. **Bindings.** Every unwrap names the configured wrapping key (`key_id`),
   so a ciphertext under any other key is refused. Every unwrap carries the
   encryption context `{"cratectl-key-id": ID}`, so a ciphertext wrapped for
   one key ID does not unwrap as another. Customers must wrap with the same
   context.
4. **All or nothing.** If any key fails to unwrap, or unwraps to anything
   but 256 bits, cratectld does not start. It never serves with part of its
   keyring. The error names the key ID and the service's exception (for
   example `DisabledException`), never key material.
5. **Bounds.** The endpoint must be HTTPS, or plain HTTP on loopback only,
   without a path, query or user information. A wrapped key is 1–6144 bytes
   (the KMS ciphertext limit), and a service answer is read up to 64 KiB.
6. **Scope.** cratectl consumes keys; it does not create, rotate, disable or
   delete them, and administers no key management service (GOAL section
   4.1). Any service that implements the AWS KMS JSON API may be used.

## Consequences

Disabling the wrapping key, or revoking cratectl's permission to decrypt
with it, stops every cratectld from starting until it is restored. Running
daemons keep the keys they unwrapped; restart them to apply a revocation.
Because unwrapping happens only at startup, a service outage does not
interrupt a running daemon but does stop new ones. Other KMS APIs (Google
Cloud KMS, Azure Key Vault, PKCS #11 HSMs) are not integrated; key files
remain available for them.
