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
to remove the policy. Legacy cosign `.sig` tag signatures are not evaluated.
