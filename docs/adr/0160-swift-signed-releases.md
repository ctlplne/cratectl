# 0160: Swift signed releases

Status: accepted. Local macOS ARM64 evidence with stock SwiftPM 6.4 and real
PostgreSQL; no Linux replay yet, because CI has no pinned Swift toolchain.
No schema change: the signature lives in the release record.

## Problem

SE-0391 lets a publisher sign a Swift release and SwiftPM verify it. cratectl
refused signed publications and signed remote releases (ADR 0082, ADR 0104),
because nothing verified the signatures and an unverified signature must
never be served as if it were trusted. cratectl never signs (GOAL 4.1). It
verifies the signatures publishers make.

## Decision

1. **Format.** cratectl reads `cms-1.0.0` as stock SwiftPM 6.4 produces it:
   - a detached CMS SignedData (RFC 5652) with SHA-256 and ECDSA on P-256;
   - one signer, named by issuer and serial number or by subject key
     identifier, with its certificate embedded;
   - no signed attributes. When present, they must name id-data and carry
     the content's digest. Unsigned attributes are ignored, so a timestamp
     they carry is not trusted.

   `internal/crypto` verifies these signatures. Its tests include a vector
   that stock SwiftPM produced.
2. **Policy.** Administrators set a hosted or proxy Swift repository's
   signature policy with `PUT /api/v1/repositories/NAME/signature-policy`:
   - `swift_certificates`: 1–16 PEM root certificates;
   - `require_signed`: whether unsigned releases are refused.
3. **Publication.** A signed publication sends:
   - `X-Swift-Package-Signature-Format: cms-1.0.0`;
   - `source-archive-signature`;
   - `metadata-signature` whenever it sends metadata.

   The archive signature must verify over the archive's SHA-256, under the
   policy's roots, for code signing, at the time of publication. The
   metadata signature and each manifest's embedded signature must verify by
   the same certificate. A manifest's signature is its last line,
   `// signature: cms-1.0.0;BASE64`, over every byte before that line's
   newline. Refusals answer `422`:
   - `invalid_swift_signature`: the signature parts or format are wrong;
   - `swift_signature_untrusted`: the repository has no roots;
   - `swift_signature_invalid`: a signature does not verify;
   - `swift_signature_required`: the release is unsigned and the policy
     requires signatures.
4. **Record and serving.** The release record keeps the archive signature,
   the signer's subject, the SHA-256 fingerprint of its certificate and the
   time it was verified.
   - Release metadata carries `resources[].signing` with
     `signatureBase64Encoded` and `signatureFormat`.
   - Archive downloads carry `X-Swift-Package-Signature-Format` and
     `X-Swift-Package-Signature`.
   - Manifests are served as published, with their embedded signatures.
   - Replicas serve the same record.
5. **Current policy.** A repository applies its current policy on every
   read:
   - While signatures are required, unsigned releases are withheld.
   - A signed release is withheld once its signature no longer verifies
     under the current roots. It is checked at its original verification
     time, so a certificate that expires after publication does not
     withdraw it.

   Listings omit withheld releases, and reads answer `403`
   `swift_signature_policy_unsatisfied`. In a group, the policy of the
   member that owns the identity applies.
6. **Proxies.** A proxy with roots verifies a signed remote release (its
   archive signature and each manifest) as a publication is verified before
   caching it, and serves the signature.
   - Without roots, a signed remote release fails as
     `upstream_swift_signature_untrusted`.
   - A signature that does not verify fails as
     `upstream_swift_signature_invalid`.

   Both failures withdraw the release from listings until it verifies. A
   proxy's listing comes from its remote, so a version its policy withholds
   is still listed; reading it answers `403`.

## Consequences

- Stock SwiftPM validates signatures end to end through hosted
  repositories, proxies and replicas.
- cratectl does not check certificate revocation. Clients can check it
  themselves (`certificateRevocation`).
- `cms-1.0.0` carries no trusted timestamp. The journaled publication is
  cratectl's record of when a signature verified.
- Keychain signing identities (`--signing-identity`) produce the same
  format. Only P-256 keys verify.

## Evidence

- `TestSwiftSignedReleasesWithStockSwiftPM`:
  - stock SwiftPM signed with a publisher chain;
  - the repository refused unsigned releases, another root's signatures and
    signed releases without roots;
  - consumers with SwiftPM's signature validation resolved and ran the
    trusted releases and failed on an untrusted root and an unsigned
    release;
  - rotating the roots withheld the releases a removed root signed;
  - a proxy with roots served the signatures, and one without refused them.
- The Swift replication journeys sign every release. Their consumers
  require valid signatures from the replica.
- `VerifyDetachedCMS` unit tests cover the stock vector and each refusal.
