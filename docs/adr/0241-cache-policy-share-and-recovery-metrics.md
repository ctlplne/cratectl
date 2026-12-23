# 0241. Cache, policy, tenant share and recovery metrics

Status: accepted. Extends migration 23.

## Problem

GOAL.md section 16 names twelve things that an operator must be able to observe
through standard interfaces. Five had no metric: tenant fairness, cache answers,
storage integrity, policy denials and recovery status. ADR 0196 left integrity
out because reading it would have scanned every check ever made.

## Decision

1. **Cache.** Every proxied path is resolved in one function, which counts how it
   was answered: `hit`, `stale`, `revalidated`, `filled`, `absent_remembered`,
   `absent`, `withheld` or `failed`. It counts paths, not client requests: one
   request can need several, and a group may ask several members. A client that
   leaves is not counted.
2. **Policy.** A response that withholds content because of policy counts by reason:
   `denied`, `review_required`, `signature`, `checksum_authority` or `release`. The
   store now returns these as their own errors, which still are `ErrDenied`. A
   caller without permission is not counted here. It appears as `auth_denied`
   among the requests.
3. **Shares.** Gauges give the number of tenants that hold transfer slots and the
   slots of the busiest one. A counter gives the requests refused although slots
   were free, because their tenant had its share (ADR 0239). A full server and a
   busy tenant can so be told apart.
4. **Integrity and recovery.** `cratectl.recovery_health()` counts damaged stored
   objects, integrity schedules that are blocked or late, failed jobs by queue, and
   jobs, fetches and uploads whose holder let its lease end. As in ADR 0196, only
   counts leave the function, and a scrape that cannot read them says so rather
   than reporting zeros.
5. **What damage is.** A tenant stores a digest once, so missing or corrupt bytes
   are one object, however many repositories list them, and one repair ends the
   finding for all. The latest conclusive check decides. A check that could not
   read the object decides nothing. Bytes that nothing lists any more do not count.
6. **Cost.** Two partial indexes hold only damaged checks and failed jobs. A third,
   on tenant, digest and time, finds an object's latest check. It took 140 MB for
   a million checks. With a million checks and a million jobs the read took about
   5 ms once cached and 33 ms at first, on a Mac.
7. **Labels** are fixed sets. Nothing names a tenant, repository, package or path.
   Which tenant is busy, or which file is damaged, is in the management API.

## Consequences

An operator can alert on damage, on work that nobody finishes and on refusals by
policy. The counters start again with each process, and the gauges of the database
are the same from every server, so alerts should use the maximum, not the sum.
Damage is only as current as the checks: an installation without an integrity
schedule reports none.
