# Image signatures and attestations

cratectl stores cosign signatures and attestations as OCI referrers and can
require them before images are pulled. Signing happens in your own tooling
with your own keys; cratectl verifies with the public keys you give it and
never contacts a transparency log or other public service.

Sign and attest with stock cosign using a signing config that names no public
services:

```sh
cosign sign --key cosign.key --signing-config offline-signing.json registry.example.test/images/app@sha256:...
cosign attest --key cosign.key --signing-config offline-signing.json --type slsaprovenance1 --predicate provenance.json registry.example.test/images/app@sha256:...
```

Require them for consumers of a hosted OCI repository:

```sh
curl --header @/private/admin.header --request PUT \
  --data '{"policy": {"public_keys": ["<PEM>"], "required_predicates": ["https://sigstore.dev/cosign/sign/v1", "https://slsa.dev/provenance/v1"]}}' \
  https://cratectl.example.test/api/v1/repositories/images/signature-policy
```

A reader's manifest pull then succeeds only when, for every required predicate
type, a Sigstore bundle attached to that manifest verifies under one of the
trusted keys and names the manifest digest; otherwise it answers
`403 DENIED` with the missing predicates. HEAD requests, the signature and
attestation artifacts themselves, and repository writers (who sign) are not
gated. `GET /api/v1/repositories/images/signatures?image=app&digest=sha256:...`
reports what verified. Consumers can also check offline with
`cosign verify --key cosign.pub --insecure-ignore-tlog`. Send `{"policy": null}`
to remove the policy.

Legacy cosign signatures count too. Cosign 1 and 2 store an image's signature
under the tag `sha256-DIGEST.sig` and its attestations under
`sha256-DIGEST.att`. A legacy signature counts as
`https://sigstore.dev/cosign/sign/v1` when it signs this manifest digest
under a trusted key, or under a certificate the policy's roots trust (see
below). A legacy attestation counts toward its in-toto predicate in the same
way. Legacy signature and attestation manifests are served under the
policy, as attached bundles are, so clients can verify them.

A group applies the policy of the hosted member that holds the image: a pull
through the group is refused exactly as a direct pull from that member
would be, and writers of that member are not gated.

## Certificates from your own PKI

Publishers who sign with a key certified by your own certificate authority
attach that certificate:

```sh
cosign sign --key release.key --certificate leaf.pem --certificate-chain root.pem IMAGE@DIGEST
```

To trust such signatures, name the root certificates and, optionally, the
identities a signing certificate must carry:

```json
{"policy": {"public_keys": [],
 "certificate_roots": ["-----BEGIN CERTIFICATE-----\n..."],
 "certificate_identities": ["release@acme.example"],
 "required_predicates": ["https://sigstore.dev/cosign/sign/v1"]}}
```

A Sigstore bundle then counts when all of these hold:
- the certificate it carries chains to one of those roots for code
  signing, through any intermediates in the bundle;
- if identities are named, the certificate carries one of them as an email
  or URI subject alternative name;
- its signature verifies under the certificate's key.

Attestations signed the same way count toward their predicates. Nothing is
looked up: no transparency log or timestamp authority is consulted, so the
certificate must be valid when the image is pulled. The verification report
names the identity that matched. A policy can trust keys and roots together.

## Notary Project signatures

To require Notation signatures, trust your code-signing root certificates and
require the Notation signature type:

```json
{"policy": {"public_keys": [], "notation_certificates": ["-----BEGIN CERTIFICATE-----\n..."],
 "required_predicates": ["application/vnd.cncf.notary.signature"]}}
```

A Notation signature, JWS (`application/jose+json`) or COSE
(`application/cose`, from `notation sign --signature-format cose`), counts
when:

- its certificate chain reaches one of those roots with code-signing usage
  at its signing time;
- an expiry, if any, has not passed;
- its signature verifies;
- it names the pulled manifest digest.

Cosign keys and Notation roots can be combined in one policy (ADR 0184).

To honour revocations, add your authorities' certificate revocation lists,
as PEM `X509 CRL` blocks, at most 16:

```json
{"policy": {"public_keys": [], "notation_certificates": ["-----BEGIN CERTIFICATE-----\n..."],
 "notation_crls": ["-----BEGIN X509 CRL-----\n..."],
 "required_predicates": ["application/vnd.cncf.notary.signature"]}}
```

A list applies to the certificates its issuer issued and signed it for. A
signature whose certificate an applicable list revokes is refused. So is
one where every applicable list for a certificate is past its next update,
so replace lists before then. cratectl does not fetch lists or ask OCSP
responders. Certificates no list covers are not checked.

To rely on an RFC 3161 time-stamping authority's clock instead of each
signer's, name its root certificates, at most 16, and sign with
`notation sign --timestamp-url URL --timestamp-root-cert ROOT.pem`:

```json
{"policy": {"public_keys": [], "notation_certificates": ["-----BEGIN CERTIFICATE-----\n..."],
 "notation_timestamp_certificates": ["-----BEGIN CERTIFICATE-----\n..."],
 "required_predicates": ["application/vnd.cncf.notary.signature"]}}
```

A signature then counts only with a time-stamp token over its signature
from an authority under one of those roots, whose certificate's only
extended key usage is a critical time stamping. Its certificate chain is
checked at the token's time instead of the signing time it claims. Without
these roots, tokens are ignored (ADR 0213).

## RubyGems signatures

A RubyGems repository's signature policy names the publishers' root
certificates, and verifies gem signatures as `gem install -P HighSecurity`
does when gems are published, first cached or replicated, and again on every
read. See [RubyGems signatures](rubygems.md#signatures) (ADR 0218).

## Maven artifact signatures

A Maven repository can require the detached OpenPGP signatures that Maven
publishers deploy beside each file (`app-1.0.jar.asc`). Pin the
ASCII-armored public keys you trust, at most 16, in the repository's
settings:

```json
{"name": "libs", "format": "maven", "settings": {"maven_signature_keys": ["-----BEGIN PGP PUBLIC KEY BLOCK-----\n...\n-----END PGP PUBLIC KEY BLOCK-----\n"]}}
```

A consumer is then served an artifact file only when the file's `.asc` in
the same repository verifies under one of those keys. Otherwise the request
is refused with `403 maven_signature_required`, which fails the Maven
build. The response names the verifying key in `X-Cratectl-Signature-Key`.
Signature, checksum and `maven-metadata.xml` files are served as they are,
and `HEAD` reports a file without checking its signature. A writer of the
repository may read unsigned files, so a deploy can finish before its
signatures are uploaded.

A proxy with pinned keys fetches each file's `.asc` from its upstream. A
group applies the policy of the member that serves the file. Keys must be
RSA or Ed25519 with SHA-2 signatures; signing subkeys bound to a pinned key
count. cratectl remembers each verified file by its digest, its signature's
digest and the pinned keys, so a file is hashed for verification once.

### Sigstore bundles

A Maven repository can instead, or also, require the Sigstore bundles that
Maven Central publishes beside files (`FILE.sigstore.json`), verified
offline against Sigstore's trusted root for the publishers you accept (ADR
0177):

```json
{"settings": {"maven_sigstore": {"trusted_root": "<the contents of trusted_root.json>",
  "identities": [{"issuer": "https://token.actions.githubusercontent.com",
                  "subject_prefix": "https://github.com/sigstore/sigstore-java/"}]}}}
```

A consumer's GET of an artifact file is served only if the file's bundle in
the same repository verifies. That covers:

- the bundle's Rekor entry: by its signed timestamp, or, for Rekor v2, by
  inclusion proof with an RFC 3161 timestamp (ADR 0182);
- its Fulcio certificate chain and publisher identity;
- its signature, which must sign the file's exact SHA-256. A bundle that
  signs a SHA-384 or SHA-512 digest is refused.

Otherwise the request is refused with `403 maven_sigstore_required`. The
response names the verifying workflow in `X-Cratectl-Signature-Identity`. As
with OpenPGP keys:

- writers read unsigned files;
- HEAD, checksums, bundles and `maven-metadata.xml` are exempt;
- a proxy fetches bundles from its upstream;
- a group applies the policy of the member that serves the file.

The policy covers every file a client reads, including parent POMs and
imported BOMs. A project whose BOMs come from unsigned publishers cannot
resolve through a strictly signed proxy. Put such publishers behind a
separate repository in a group.