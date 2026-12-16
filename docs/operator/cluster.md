# Clustered serving

Run several `cratectld serve` nodes behind a load balancer (ADR 0146). Every
node must use:

- the same database (`CRATECTL_DSN`, nonowner runtime role);
- the same `--object-store-config` bucket, which holds every object;
- the same `--pagination-key-file`, distributed privately. It seals listing
  cursors, download grants and sign-in ceremonies.

Each node keeps its own `--objects` directory as a verified cache; it can
be lost and is restored from the bucket on demand. Run `cratectld worker`
processes anywhere; they take jobs by lease.

Behaviour to expect:

- **Node failure:** other nodes keep serving and accepting writes. No
  acknowledged publication is lost. Leases held by the failed node expire
  (see `--proxy-lease`).
- **Bucket outage:** publication fails on every node until the bucket
  returns. Cached content stays served; uncached content is refused.
- **Sign-in:** OIDC, SAML and passkey sign-ins may start on one node and
  finish on another. Each challenge is accepted once cluster-wide.

High availability also depends on the database's and bucket's own HA. A
cluster on one host does not protect against host failure.
