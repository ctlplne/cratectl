# 0196: Operational health in the metrics

Status: accepted. Local macOS ARM64 evidence with real PostgreSQL; no native
Linux replay yet.

## Problem

GOAL section 17 asks for replication lag, scanner and feed health, queue
saturation and policy state through standard local interfaces. The metrics
covered request traffic, transfer admission and projection lag only,
so an operator could not alert on a replica that stopped passing, a
stale intelligence feed or a growing job backlog without querying each
tenant's API.

## Decision

1. **One aggregate read per scrape.** `cratectl.operations_health()`, a
   SECURITY DEFINER function in schema 22 that the runtime role may only
   execute, returns counts and ages across tenants: replicas, those failing
   and those without a complete pass, the oldest last complete pass,
   conflicts not decided as keep, feeds, stale feeds and the oldest current
   snapshot, unassessed scans, and waiting jobs per queue. No tenant,
   repository or path leaves it, as with the projection backlog.
2. **Current snapshots by version.** A feed's current snapshot is its
   highest version, as scans use it; it is stale when older than the feed's
   maximum age, and a feed without one counts as stale.
3. **Bounded cost.** Unassessed scans and waiting jobs are read through
   their partial indexes and feeds' current snapshots through the snapshot
   key, under a five-second statement timeout. Integrity observations and
   denied scans have no such index and are left out rather than scanned at
   each scrape.
4. **Fixed labels.** Waiting jobs carry the queue as their only label,
   limited to the known queues and `other`. A scrape that cannot read the
   state reports `cratectl_operations_health_readable 0` and omits the
   gauges rather than reporting zeros. OTLP export carries the same gauges.

## Consequences

Operators alert on replication, intelligence and queue health from the
metrics endpoint, then find the repository or feed in the console. Schema 22
gains one function, so its checksum changed before acceptance.
