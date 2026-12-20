# 0213: Notation signature timestamps

Status: accepted. Local macOS ARM64 evidence with stock notation 1.3.2 and
stock OpenSSL 4.1.1 as time-stamping authorities; Linux replay pending.

## Problem

A Notary Project signature names the time it was signed in its protected
header. The signer asserts that time, and cratectl checked the signing
chain at it (ADR 0184), so a signature stays acceptable as long as its
signer claims a time within the certificate's validity.

`notation sign --timestamp-url` asks an RFC 3161 time-stamping authority to
countersign the signature value. The token goes in the envelope's
unprotected `io.cncf.notary.timestampSignature` header, in JWS and in COSE.
The authority, not the signer, attests when the signature existed. cratectl
read none of it.

## Decision

1. **Policy.** A hosted OCI repository's signature policy may name
   `notation_timestamp_certificates`: up to 16 PEM roots of time-stamping
   authorities, beside `notation_certificates`, which they require.
2. **Verification.** With timestamp roots, a Notation signature counts only
   when its envelope carries a time-stamp token, and the token holds up:
   - it stamps the signature value with a SHA-256, SHA-384 or SHA-512
     imprint;
   - its one signer is a certificate it embeds, whose extended key usage is
     critical and only time stamping;
   - that certificate chains at the token's time to one of the roots;
   - its signed attributes bind the TSTInfo, and its ECDSA or RSA
     signature verifies.

   These are the rules Sigstore bundles' tokens already meet, in the same
   verifier. The signing chain is then checked at the token's time instead
   of the claimed signing time. Revocation lists and expiry apply as
   before. Without timestamp roots, tokens are ignored and the claimed
   time is used, as before.
3. **Scope.** A missing token, a token from an authority under no named
   root, a token over other bytes and an altered token all fail
   verification, so the signature does not count.

## Consequences

- Repositories that require timestamps rely on their authorities' clocks,
  not their signers'.
- cratectl checks the signing chain at the token's time. Stock notation
  also requires validity across the token's stated accuracy, so it is
  stricter by at most that accuracy.
- Authorities' revocation is not checked. cratectl requests no timestamps:
  signers do.
- Evidence: `TestNotationTimestampsWithStockNotationAndOpenSSL`. Against the
  parent commit, a policy naming timestamp roots was refused (400).
