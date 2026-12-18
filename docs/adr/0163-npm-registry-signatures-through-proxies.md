# 0163: npm registry signatures and provenance through proxies

Status: accepted. Local macOS ARM64 evidence with stock npm 11.16.0, real
PostgreSQL and the public registry.npmjs.org; no Linux replay yet. No schema
change.

## Problem

registry.npmjs.org signs every version. `dist.signatures` holds ECDSA
signatures over `name@version:integrity` under the keys at
`/-/npm/v1/keys`. A version published with provenance also lists
`dist.attestations`, a link to Sigstore bundles of npm's publish attestation
and the SLSA provenance statement. `npm audit signatures` verifies both. An
npm proxy reduced each version's `dist` to the pinned integrity and had no
keys or attestations route. A client behind cratectl therefore could verify
neither.

## Decision

1. **Descriptor.** A proxy keeps a version's `dist.signatures` and
   `dist.attestations` in its source descriptor, beside the pinned
   integrity, and in the metadata of the cached tarball. It keeps up to 16
   signatures, each with its key ID and signature only. Of the attestations
   entry it keeps the link and the provenance predicate type. A registry
   signs its own integrity string, and attestations bind its sha512 digest.
   Both are therefore kept only when cratectl serves that exact integrity,
   a single sha512 value. Malformed fields fail the catalog with
   `upstream_metadata_invalid`. An attestations link outside the proxy's
   configured sources fails it as such a tarball URL does.
2. **Keys.** `GET /npm/REPOSITORY/-/npm/v1/keys` serves the signing keys of
   the repository's proxy sources:
   - For a proxy, its upstream's document, refreshed as a catalog is.
   - For a group, the union of its proxy members' keys.

   Keys are checked for shape only; clients decode them. A hosted
   repository answers 404, and so does a group without a proxy source that
   publishes keys. npm then audits no registry signatures through it.
3. **Attestations.** Served packuments point `dist.attestations.url` at
   `/npm/REPOSITORY/-/npm/v1/attestations/NAME@VERSION`. The link carries the
   repository's path because pacote resolves it against the registry URL.
   That route serves the attestations of the version the repository serves,
   from the proxy source that provides it. The first request fetches them
   from the link the descriptor recorded and caches them at
   `npm-attestations/NAME/KEY`.

   Before cratectl keeps them, every in-toto statement must name the
   version's package URL (`pkg:npm/NAME@VERSION`) and its tarball's sha512
   digest. Its predicate type must also match the listed one. Otherwise the
   fill fails with `upstream_integrity_failure` and nothing is kept. Bundles
   are kept verbatim. Other fields of the upstream document, such as
   pre-signed storage URLs, are not kept.
4. **Policy.** Keys and attestations describe packages and are not package
   content. As with catalogs, require-review does not gate them. The version
   they describe is still gated: a version the repository hides has no
   attestations.
5. **No signing.** cratectl signs nothing (GOAL 4.1). Without pinned keys
   it verifies no npm signature itself; clients verify against the
   registry's keys.
6. **Pinned keys.** An npm proxy's `settings.npm_signature_keys` pins the
   registry's signing keys, each with the key ID and base64 DER key that
   `-/npm/v1/keys` lists. cratectl then evaluates the signatures itself. A
   version is offered only if it has a registry signature by a pinned key
   and every signature by a pinned key verifies over
   `name@version:integrity`. Signatures by other keys are ignored. Other
   versions are withheld from the catalog, and dist-tags naming them are
   dropped. Pinned keys come from the operator, not from the upstream, so
   an upstream that later serves forged signatures cannot have them
   accepted. Hosted
   packages carry no registry signature. Through a group that mixes hosted
   and proxied packages, `npm audit signatures` reports the hosted ones as
   missing a signature.

## Consequences

- The kept fields are part of a descriptor's identity. After an upgrade, a
  proxy's refreshed catalogs therefore give signed versions new
  descriptors. Their tarballs are fetched once more under the new
  descriptor. Decisions follow the tarball digest, so reviews carry over.
- A client trusts the keys its registry serves, as it trusts
  registry.npmjs.org. Through cratectl, it trusts cratectl's copy of the
  upstream's keys.
- npm 11 first looks for a registry's keys in Sigstore's TUF repository,
  which names only public registries. For a cratectl URL it then fetches
  `-/npm/v1/keys`, with a warning.
- Requiring provenance in repository policy remains future work, since
  cratectl would have to verify Sigstore bundles itself. So do signatures
  and provenance for PyPI and Maven.
