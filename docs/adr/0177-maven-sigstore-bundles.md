# 0177: Maven Sigstore bundles, and naming cratectl to upstreams

Status: accepted. Local macOS ARM64 evidence with stock Maven 3.10.0
through proxies of Maven Central and real PostgreSQL. A unit test verifies
sigstore-java 2.4.0's jar bundle offline. No Linux replay yet. No schema
change: the policy is a repository setting.

## Problem

GOAL section 7 asks for signature and provenance evaluation across
formats. Maven Central now publishes Sigstore bundles (`.sigstore.json`)
beside artifacts. These are message signatures: the publisher's key signs
the file's SHA-256 directly, and Rekor records a `hashedrekord` entry.
cratectl verified only DSSE bundles (ADR 0175) and OpenPGP signatures for
Maven (ADR 0171).

Measuring this exposed a second problem. cratectl's upstream client sent
Go's default User-Agent, which Maven Central throttles with 429 because many
crawlers share it.

## Decision

1. **Message signatures.** `VerifySigstoreBundle` accepts a bundle with a
   `messageSignature` (`SHA2_256`) instead of a DSSE envelope, and refuses
   one that carries both. The Rekor entry must be `hashedrekord` 0.0.1 and
   record the digest, the signature and the certificate. The signature
   must verify over the digest with the certificate's key (ECDSA P-256 or
   RSA). The result reports the signed SHA-256.
2. **`maven_sigstore` on hosted and proxy Maven repositories.** The policy
   takes the trusted root and accepted identities, as ADR 0175's do. A
   consumer's GET of an artifact file needs `FILE.sigstore.json` from the
   same repository, verifying for an accepted publisher and signing the
   file's exact digest. Otherwise the GET is refused with
   `403 maven_sigstore_required`. The exemptions follow ADR 0171: writers,
   HEAD, checksums, bundles and metadata. Proxies fetch bundles upstream.
   Verified results are cached by file digest, bundle digest and policy.
3. **A product User-Agent.** Every upstream request without one now sends
   `User-Agent: cratectl`: proxy fetches, token exchanges, transfers and
   notification deliveries. It names the product only.

## Consequences

- A strict policy covers parent POMs and imported BOMs too. Publishers
  without bundles belong behind another repository of a group.
- Ed25519 message signatures cannot be verified over a digest and are
  refused. Fulcio issues ECDSA certificates.
- The DSSE and message forms share one verifier: inclusion proofs are
  checked when present, and SCTs are not (ADR 0175).
