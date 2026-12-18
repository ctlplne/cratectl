# Sigstore conformance vectors

These directories are copied unmodified from
[sigstore-conformance](https://github.com/sigstore/sigstore-conformance) at
commit `c1624868f2fc2ad15a67159304d70e8d74703294`, from
`test/assets/bundle-verify/` (the `rekor2-*` cases) and `test/assets/a.txt`.
sigstore-conformance is licensed under the Apache License 2.0, as its README
states; the copyright remains with its authors.

Each case holds a bundle, a trusted root, and optionally the signing
`identity` and `issuer`. Without them the conformance suite's defaults
apply: the identity
`https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main`
and the issuer `https://token.actions.githubusercontent.com`. The artifact
is `a.txt`. A case whose name ends in `_fail` must not verify.
