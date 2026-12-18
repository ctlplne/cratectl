# 0182: Rekor v2 entries dated by RFC 3161 timestamps

Status: accepted. Unit tests run 41 cases from sigstore-conformance, offline:
31 Rekor v2 cases, and 10 Rekor v1 checkpoint, inclusion proof and timestamp
cases. Every valid case verifies and signs the suite's artifact. Every
`_fail` case is refused. No Linux replay yet.

## Problem

The Sigstore verifier of ADR 0175 required a Rekor entry's signed entry
timestamp, and dated the signature by the entry's integrated time. Rekor v2
logs record neither. A bundle proves that its entry is in the log with an
inclusion proof to a checkpoint the log signed. It dates the signature with
an RFC 3161 timestamp from a timestamp authority. Every such bundle was
refused, so publishers whose clients log to Rekor v2 could not meet an npm,
PyPI or Maven provenance policy.

## Decision

1. **The trusted root's timestamp authorities and log URLs.**
   `timestampAuthorities` are read with their validity. Each chain is leaf
   first and root last. A one-certificate chain is a root alone. An
   authority without certificates vouches for nothing and is ignored. Each
   transparency log's `baseUrl` host is kept, since it names a Rekor v2
   log's checkpoints.
2. **A Rekor v2 entry is the entry this signature makes.** Only
   `hashedrekord` 0.0.2 is accepted. Its body must equal the entry cratectl
   rebuilds from the bundle in RFC 8785 canonical JSON, which holds:
   - the digest the key signed: a message's digest, or the hash of a DSSE
     envelope's pre-authentication encoding with the digest the key's
     algorithm pairs with;
   - the signature;
   - the key's algorithm, such as `PKIX_ECDSA_P384_SHA_384`;
   - the certificate.
   The body's leaf hash must reach, along the inclusion proof, the root of a
   checkpoint the log signed. The proof's index, tree size and root hash
   must agree with the entry and the checkpoint. `dsse` 0.0.2 entries are
   not accepted.
3. **Checkpoints are signed notes.** A Rekor v2 checkpoint is a C2SP signed
   note. Its origin, and the name the log signs it under, are the host of
   the log's URL. Every signature line must be well formed. The log's line
   carries the log's name and key hash, which comes from the name and key
   for Ed25519, or from the SHA-256 of the key for ECDSA. That line must
   verify under the log's key. Other lines, such as witnesses'
   cosignatures, are ignored, wherever they appear.
4. **RFC 3161 timestamps.** A bundle may carry up to eight. Each is
   verified over the signature's bytes:
   - the TSTInfo's message imprint is the hash of the signature;
   - the one CMS signer's signed attributes name the TSTInfo and carry its
     digest, and its signature verifies;
   - the signer is the authority's signing certificate, which the trusted
     root pins. For a root-only chain, the signer is a certificate the
     token embeds;
   - the signer's extended key usage is critical and only time stamping;
   - the signer chains, at the token's time, to the authority's root;
   - the authority's validity in the trusted root covers that time, ends
     included.
   A timestamp that does not verify adds no time.
5. **Every proven time must fall in the certificate's lifetime.** The
   verified times are:
   - the integrated time of a Rekor v1 entry whose signed entry timestamp
     verified;
   - each verified timestamp.
   At least one is needed, and the Fulcio certificate must chain, for code
   signing, at every one. So a Rekor v2 entry needs a timestamp. A Rekor v1
   entry with an inclusion proof but no signed entry timestamp also needs a
   timestamp.
6. **Bundles from v0.2 carry inclusion proofs**, as the bundle format
   requires. A v0.1 bundle's proof stays optional.
7. **Message digests other than SHA-256.** A message signature may sign a
   SHA-384 or SHA-512 digest. The digest must be the one the key's algorithm
   pairs with. The result names the algorithm and digest. `MessageSHA256` is
   set only for a SHA-256, so Maven's policy, which compares SHA-256
   digests, refuses the others.
8. **The recorded time.** A provenance record's time is the entry's
   integrated time. A Rekor v2 entry has none, so its record uses the
   earliest verified timestamp.

## Consequences

- The verification rules follow sigstore-go's, which was read as a
  reference. Nothing of it is vendored. The conformance cases under
  `internal/crypto/testdata/sigstore/conformance` are copied unmodified,
  with attribution, from sigstore-conformance (Apache License 2.0).
- A trusted root without a log's URL cannot verify that log's Rekor v2
  entries. Sigstore's distributed roots carry the URLs.
- Ignoring timestamps that do not verify matches sigstore-go. An operator
  root that lacks an authority still accepts a Rekor v1 bundle by its
  integrated time. A timestamp that does verify must still fall within the
  certificate's lifetime.
- Witness cosignatures are not verified, and SCTs are still not checked.
- Log keys must be ECDSA or Ed25519. A Rekor v2 entry's Fulcio key must be
  ECDSA P-256, P-384 or P-521, or RSA of 2048, 3072 or 4096 bits.
- PEP 740 attestations, as the PEP defines them, carry no timestamps. A
  PyPI attestation whose only entry is in a Rekor v2 log therefore does not
  verify.
