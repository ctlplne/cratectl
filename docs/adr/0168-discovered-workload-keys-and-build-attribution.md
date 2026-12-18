# 0168: Discovered workload keys and build attribution

Status: accepted. Local macOS ARM64 evidence with stock curl and OpenSSL and
real PostgreSQL. A GitHub Actions workflow exchanges a live token on Linux;
that run is not yet recorded. Migration 22, not yet accepted, gains the
`workload_credentials` table, with forced RLS like every tenant table, and
new columns on `workload_trust_policies` and `builds`.

## Problem

Workload trust policies pinned their issuers' public keys. Public CI
platforms such as GitHub Actions rotate their signing keys, so pinned keys
go stale. GOAL section 8 also asks for evidence attribution to CI
identities. A build recorded with an exchanged credential named only the
policy's actor, not the job that recorded it.

## Decision

1. **Discovery.** A policy may set `discover_keys`, with optional
   `networks`, instead of `public_keys`; a policy cannot have both. The
   server reads the issuer's OpenID discovery document through the
   upstream client. It is confined to the issuer's origin and path, the
   policy's networks and the server's allowed private networks, and it
   trusts the system and operator roots. The document must name the same
   issuer and a `jwks_uri` under it. Its RSA, P-256 and Ed25519 keys
   verify tokens.
2. **Cache and rotation.** Discovered keys are cached per issuer and
   network set for five minutes. A token that fails under cached keys
   fetches them once more, at most every 30 seconds per issuer. So a
   rotation takes effect, a retired key stops verifying once the issuer
   drops it, and refused tokens cannot drive repeated requests to the
   issuer.
3. **Attribution.** An exchange records the credential's hash with its
   policy, issuer, subject, matched claims and credential ID, in the same
   transaction that issues it. A build recorded with that credential
   stores this as `workload`. It returns it, journals it in
   `build.recorded`, and carries it into release evidence. Rows are
   removed a day after their credential expires, at most 100 per
   exchange; builds keep their copy.
4. **Live CI identity.** A separate workflow job is the only one allowed
   to request its GitHub Actions OIDC token, and it runs no third-party
   client. Stock curl requests the token for audience `cratectl-ci`, and a
   discovering policy that pins the repository and ref exchanges it. The
   job sees the token only inside the test, which never prints it.
5. **Failures.** Refusals remain a uniform 401 that reveals nothing about
   policies. A store failure during an exchange is now answered as a
   server error instead of being reported as a refusal.

## Consequences

- Disconnected installations keep pinned keys; discovery needs egress to
  the issuer.
- Attribution covers builds. Publications are attributed through the
  exchange and publication journal events.
