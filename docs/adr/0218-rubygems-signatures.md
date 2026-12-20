# 0218: RubyGems signatures under a repository's signature policy

Status: accepted. Local macOS ARM64 evidence with stock RubyGems 4.1.0
and OpenSSL; Linux replay pending.

## Problem

gem build signs each member of a .gem with the key of the last certificate
in the gemspec's `cert_chain`, and `gem install -P HighSecurity` refuses a
gem whose signatures do not verify under certificates its user trusts.
cratectl stored those signatures but did not verify them, so a repository
or proxy could not refuse unsigned gems or gems signed by an unknown
publisher, and a client trusting cratectl rather than each publisher had
no assurance.

## Decision

1. **Policy.** A hosted or proxy RubyGems repository's signature policy
   names 1 to 16 PEM root certificates (`rubygems_certificates`) and may
   require signatures (`require_signed`). Administrators set it, as for OCI
   and Swift.
2. **Verification.** A gem verifies as `gem install -P HighSecurity` would
   verify it: its chain, root first, links each certificate to the one
   before it by signature (gem cert issues certificates without a CA
   constraint), every certificate is valid at the time, the root is
   self-signed and trusted when one of the policy's certificates has its
   subject and public key (so a root re-signed with the same key stays
   trusted), and the last certificate signed every member other than the
   signatures: RSA and ECDSA keys over the SHA-256 of the member's SHA-256,
   Ed25519 over the digest itself. The primitives live in `internal/crypto`.
3. **Where.** A gem published to a hosted repository is refused with 422
   when it is unsigned and signatures are required
   (`rubygems_signature_required`) or carries signatures that do not verify
   (`rubygems_signature_invalid`). A proxy refuses to cache such a gem
   (`upstream_signature_required` or `upstream_signature_invalid`), which
   withholds the release. A hosted replica under a policy inspects each gem
   it pulls and records the signatures as they verify under its own roots,
   never the source's record, and refuses the entry otherwise.
4. **Reads.** The verified chain, member digests and signatures are
   recorded with the gem. Every read applies the holding repository's
   current policy, as Swift's does (ADR 0160): a recorded signature must
   verify under the current roots at the time it was first verified, and a
   gem without one is served only while signatures are not required.
   Indexes, info files, the versions index, gemspecs, the dependency API
   and downloads follow the same rule, and a refused download answers 403
   `rubygems_signature_policy_unsatisfied`. In a group the member that
   serves a gem decides.
5. **Without a policy** gems are stored and served as before: their
   signatures stay in the archive and are not verified.

## Consequences

- An operator trusts publishers once, in the repository, and removing a
  root withholds the gems it signed until it is trusted again.
- Gems stored before a policy was set count as unsigned under it.
- `gem install -P HighSecurity` still verifies on the client; cratectl
  serves the signed bytes unchanged.
- Evidence: `TestRubyGemsSignaturesWithStockGem` and
  `TestVerifyGemSignaturesAppliesHighSecurityRules`. Against the parent
  commit the RubyGems policy was refused (400).
