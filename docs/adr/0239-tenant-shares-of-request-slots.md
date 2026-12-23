# 0239. Tenant shares of request and fetch slots

Status: accepted. Extends ADR 0003 and 0013.

## Problem

A server admits a bounded number of requests (`--transfer-concurrency`) and
of fetches from other sources (`--proxy-concurrency`). Both bounds were one
count for all tenants, taken before the caller was known. One tenant with
sixteen slow uploads, or four fetches from a source that did not answer,
stopped every other tenant. GOAL.md requires queues that are bounded,
tenant-aware and fair.

## Decision

1. A request first holds an entry slot, as many as there are transfer slots,
   until its credential, session or signed link names its tenant. It then
   moves to a transfer slot of that tenant. Sign-in routes keep their entry
   slot. Signed upload and download links count for the tenant that got them.
2. A tenant that is alone may use every transfer slot. While others are
   active, the last quarter of the slots goes only to tenants that hold less
   than an equal share. A busy tenant therefore leaves room, and under steady
   demand from several tenants each comes to its equal share.
3. A tenant is active for ten minutes after its last request, refused ones
   included, and while it holds a slot.
4. Fetch slots and repair uploads follow the same rule.
5. A refused request gets 503 `transfer_saturated` with `Retry-After: 1`, as
   before.
6. Workers already take one job per tenant in turn for each queue. This is
   now tested.

## Consequences

- With several tenants, one tenant gets at most three quarters of the slots.
  A server with one tenant loses nothing.
- Slots are not taken back. When a tenant that was alone holds all of them,
  the next tenant's first request is refused. It gets a slot when one frees.
- The shares are kept in each server process, not across a cluster.
  `--tenant-proxy-concurrency` still bounds a tenant's fetches across nodes.
- Shares are equal. Weights per tenant are not offered.
- One long job still holds its worker lane. More lanes are the remedy.
