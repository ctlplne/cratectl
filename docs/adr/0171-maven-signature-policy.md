# 0171: Maven signature policy

Status: accepted. Local macOS ARM64 evidence with stock GnuPG, stock Maven
3.10.0 and curl and real PostgreSQL; no Linux replay yet. No schema change:
the keys are repository settings.

## Problem

Maven publishers sign every deployed file with a detached OpenPGP
signature (`.asc`), and Maven Central requires them. Consumers rarely
check them; the Maven client itself does not. GOAL section 8 asks for
package-signing workflows through verification. A repository needs to
refuse files that its publishers' keys did not sign.

## Decision

1. **Pinned keys.** A hosted or proxy Maven repository's
   `maven_signature_keys` lists up to 16 ASCII-armored OpenPGP public keys.
   The keys are validated when set. They must be RSA or Ed25519, and
   bound signing subkeys are honored.
2. **Enforced on GET.** A consumer's GET of an artifact file returns the
   file only if its `.asc` in the same repository verifies under a pinned
   key. Otherwise it is refused with `403 maven_signature_required`.
   Signatures, checksums and `maven-metadata.xml` are exempt. As with the
   OCI signature policy:
   - a writer of the repository reads unsigned files;
   - HEAD reports a file without the check;
   - a group applies the serving member's policy;
   - a proxy fetches the `.asc` from its upstream.
3. **Streaming verification.** The verifier hashes the file once with the
   signature's digest algorithm and checks every pinned key against that
   digest. A large jar is therefore never held in memory. A verified
   (repository, path, file digest, signature digest, key set) is
   remembered, and the response names the verifying key.
4. **No signing.** cratectl verifies the customer's signatures and signs
   nothing (GOAL 4.1).

## Consequences

- Key expiry and revocation are not evaluated: pinning a key trusts it
  until the operator removes it.
- PyPI signatures and attestations remain future work.
- The journey covers a hosted repository. Proxy and group enforcement take
  the same path but have no stock-client journey yet.
