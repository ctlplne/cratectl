# 0146: Clustered serving, failover and partitions

Status: accepted for the named single-host topology below. GOAL section 13
says a one-host cluster cannot qualify multi-host HA: independent hosts
remain a qualification blocker.

## Problem

GOAL section 13 requires supported clustered deployments, exercised node
failure, storage interruption and network partitions, and RPO and RTO
measured against a named topology (OPS.CLUSTER, OPS.FAILOVER,
OPS.PARTITIONS, OPS.RPO-RTO).

## Topology

Any number of `cratectld serve` nodes share:

- one PostgreSQL database, the system of record: metadata, journal, leases,
  jobs, retrieval state, credentials and sign-in challenges;
- one S3-compatible bucket (`--object-store-config`) that holds every
  object durably; each node's `--objects` directory is a verified cache;
- one `--pagination-key-file`, the secret behind listing cursors, download
  grants and now sign-in ceremony state.

Workers (`cratectld worker`) take jobs by database lease, as before.

## Decision

1. **No node-local truth.** A publication is acknowledged only after the
   bucket and the database commit it. A node missing an object restores it
   from the bucket and verifies its digest before serving it.
2. **Sign-in across nodes.** OIDC, SAML and passkey ceremony state is
   sealed with a key derived (HKDF, label `cratectl sign-in v1`) from the
   shared pagination secret. Ceremonies may start on one node and finish on
   another. Their challenges are spent through the SECURITY DEFINER
   `cratectl.spend_sign_in_challenge` into a private table, so a replay is
   refused on every node. This replaces the per-process guard of ADRs 0143
   and 0144.
3. **Failure behaviour.**
   - A killed node loses no acknowledged publication; the other nodes keep
     reading and writing.
   - Proxy and job leases held by a dead node expire and are taken over.
   - With the bucket unreachable, publication fails closed on every node.
     Content a node holds and has verified locally stays served, and
     content it does not hold is refused. Both recover when the bucket
     returns, without restart.

## Measurements (named topology, one macOS ARM64 host)

Two nodes, one PostgreSQL 16, one Versity Gateway 1.12.0 bucket, 64 KiB
objects:

- **RPO for acknowledged publications: 0.** Every acknowledged publication
  survived killing a node with SIGKILL.
- **RTO, surviving node:** it served immediately; its first read after the
  failure completed within about 0.1 s.
- **RTO, failed node:** it restarted to ready in about 0.2 s.
- **Bucket partition:** publication resumed within about 0.1 s of the
  bucket's return.

## The database fails over

Measured on 2026-12-25 on the same host with two nodes, one worker, and a primary
and a synchronous standby of PostgreSQL 16, each member with a network of its own
to every dependency (`TestClusterOutlivesPartitionsAndDatabaseFailovers`):

- The primary's machine is killed while clients publish through both nodes and an
  integrity sweep runs. The standby is promoted by hand.
  **RPO 0**: all 88 acknowledged publications are there. **RTO 0.7 s** from the kill
  to the first new publication, of which the promotion took 0.15 s.
- The dead machine is rewound, follows as a standby and takes over when the second
  one is killed: nothing lost, 1.2 s.
- A node cut off from the database answers `503` at once, one whose database
  is silent after 13 s ([ADR 0262](0262-silent-dependencies.md)). The same with
  the bucket: at once, and after 30 s. The other node publishes throughout, and the
  cut-off one publishes again within 0.6 s of the network's return, without a restart.
- A change whose answer is lost after its commit happened once, and its repetition
  through either node gets the first answer.

How long a failover takes in production depends on what detects it and promotes
the standby. cratectl does neither.

## Consequences

Operators can run several nodes behind a load balancer with shared
dependencies. Placement on several hosts remains to be exercised. The
database's and bucket's own HA define the durable dependencies'
availability.
