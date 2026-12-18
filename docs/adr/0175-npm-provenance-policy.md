# 0175: Verified npm provenance policy

Status: accepted. Local macOS ARM64 evidence with stock npm 11.16.0 through a
proxy of registry.npmjs.org and real PostgreSQL. A unit test verifies the
published SLSA provenance of semver 7.8.6 offline. No Linux replay yet. No
schema change: the policy is a repository setting.

## Problem

GOAL section 7 asks cratectl to evaluate trusted publishers and
provenance. npm proxies relayed the registry's attestations and bound each
to the version's package URL and tarball digest (ADR 0163). Nothing
verified the Sigstore signatures, and no policy could require provenance
from a particular publisher.

## Decision

1. **Offline Sigstore verification in `internal/crypto`.** The operator
   supplies a Sigstore `trusted_root.json`. A bundle (v0.1 to v0.3) signed
   with a Fulcio certificate verifies when all of the following hold:
   - its Rekor entry's signed entry timestamp verifies under a log of that
     root, over the log's canonical JSON of the entry;
   - the log was valid at the entry's integration time;
   - the entry body (`dsse` 0.0.1 or `intoto` 0.0.2) records this payload's
     hash, this signature and this certificate;
   - the certificate chains, for code signing, to a certificate authority of
     the root at the integration time;
   - the certificate's OIDC issuer (Fulcio extension `.1.8`, else `.1.1`)
     equals an accepted identity's issuer, and a subject alternative name
     begins with its subject prefix;
   - the DSSE signature verifies under the certificate's key.

   Bundles signed with a bare key, such as npm's publish attestation, name
   no publisher and are not accepted.
2. **Policy on npm proxies.** `npm_provenance` names the trusted root and
   one to sixteen publisher identities. When the proxy fills a tarball, it
   also fetches the version's attestations from the upstream and binds them
   to the version. The SLSA provenance (v1 or v0.2) must then verify for an
   accepted identity, or nothing is stored and the fill fails with
   `upstream_provenance_failure`. The stored tarball records the verifying
   workflow, issuer, log index and time.
3. **Withheld after refusal.** A version refused for provenance is withheld
   from package metadata, as versions with integrity failures are, so
   clients resolve another.
4. **Policy changes release refusals.** A provenance refusal is a verdict
   of the policy in force, so a configuration change marks those fetches
   `source_configuration_changed`, and the next request verifies again.
   Integrity and authority failures are unaffected.

## Consequences

- Inclusion proofs, checkpoints and SCTs are not verified. The signed entry
  timestamp is Rekor's promise of inclusion, as for Sigstore v0.1 bundles.
  Rekor v2 logs, which issue no such promise, are not supported yet.
- The trusted root is configuration. Refreshing it when Sigstore rotates
  keys is the operator's task. A stale root refuses new signatures rather
  than accepting them.
- Versions are verified when first fetched. Already cached versions are not
  re-verified when a policy is added.
- PyPI (PEP 740) and Maven provenance remain.
