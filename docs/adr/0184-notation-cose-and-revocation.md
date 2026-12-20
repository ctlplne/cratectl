# 0184: Notation COSE envelopes and offline revocation lists

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL, stock
notation 1.3.2 and stock OpenSSL. No Linux replay yet.

## Problem

A Notation signature policy on a hosted OCI repository verified only JWS
envelopes. Notation also signs in COSE (`--signature-format cose`), so
those images could not satisfy a policy. Nothing checked whether a signing
certificate had been revoked either. A customer whose signing key leaked
could only drop the whole authority from the policy, which refused every
image it had signed.

## Decision

1. **COSE envelopes.** A layer of media type `application/cose` is a
   COSE_Sign1 message (RFC 9052), tagged or not. It must carry the same
   commitments as a JWS envelope:
   - the content type `application/vnd.cncf.notary.payload.v1+json`;
   - the `notary.x509` signing scheme, listed as critical;
   - a signing time (an epoch date-time);
   - an expiry, if present, that is critical and has not passed;
   - no critical header the scheme does not define, such as a
     verification plugin.
   The `x5chain` (RFC 9360) must reach a trusted root for code signing at
   the signing time. The signature over the `Signature1` structure must
   verify under the leaf key (ES256/384/512 or PS256/384/512). The payload
   must name the pulled manifest's digest.
2. **A bounded CBOR reader in `internal/crypto`.** It accepts only what an
   envelope needs: definite lengths; integers; byte and text strings;
   arrays; maps with integer or text keys and no duplicates; tags; and
   false, true and null. Floats, indefinite lengths, invalid UTF-8,
   trailing bytes, more than 16 levels or 4096 items are refused. A fuzz
   target covers it.
3. **Revocation lists are supplied, not fetched.** `notation_crls` holds up
   to 16 PEM X.509 CRLs. It needs `notation_certificates`, since lists
   apply to the chains those roots verify. cratectl verifies offline, as it
   does Sigstore trust roots (ADR 0175), and never fetches CRLs or asks OCSP
   responders. Keeping lists current is the operator's task.
4. **How lists apply.** A list applies to a certificate of a verified chain
   when the certificate's issuer issued the list and signed it. A forged
   list under the same name does not apply. A signature is refused when:
   - an applicable list names its certificate, whatever the revocation
     time, because the notary.x509 scheme has no trusted time to set it
     against;
   - every applicable list for a certificate has passed its next update,
     because then nothing vouches for the certificate. A current list
     beside a stale one is enough.
   A certificate that no list applies to is not checked, nor is the root.
   A signature counts if one of its verified chains passes.

## Consequences

- Timestamps from RFC 3161 authorities are ADR 0213.

- Stock notation's COSE and JWS signatures from the same authority satisfy
  one policy. Revoking the signing certificate in a current list refuses
  both, without dropping the authority.
- An operator who supplies lists must refresh them before their next
  update, or the images they cover are refused. That fails closed.
- Notation's own verification (`notation verify`) may check revocation
  online through the certificates' distribution points. cratectl's
  decision depends only on the lists in the policy.
- Timestamped signatures (`io.cncf.notary.timestampSignature`), which
  would let a revocation after signing leave a signature valid, are not
  read.
