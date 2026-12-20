# 0221: Git LFS lock listings through proxies and groups

Status: accepted. Local macOS ARM64 evidence with stock git-lfs; Linux
replay pending.

## Problem

Only hosted repositories served the Git LFS locking API (ADR 0086); proxies
and groups answered `404`. git-lfs sends a lock listing (`git lfs locks`) to
the endpoint it downloads from, while it takes, verifies and releases locks
at the endpoint it pushes to. A checkout that downloads through a proxy or
group therefore asks that proxy or group for its locks. git-lfs reads the
`404` as an empty listing, so `git lfs locks` reported no locks while the
remote or a hosted member held some.

## Decision

1. **Proxies** answer `GET locks` with their remote's listing. The request
   goes to `locks` under the upstream URL with the proxy's credential and
   network rules, carrying only git-lfs's listing parameters (`path`, `id`,
   `cursor`, `limit` and `refspec`). Redirects are refused. A page is
   bounded at 1 MiB and 1,000 locks, and each lock's fields are bounded.
   The remote's lock IDs, owners and cursor pass through unchanged.
2. **Groups** answer `GET locks` with the locks of the members the caller
   may read, ordered by ID and paged by ID. A hosted member's locks come
   from its own lock table, and a proxy member's from its remote. A member
   the caller cannot read is skipped, as for objects. A member whose remote
   offers no locking adds none. A member with more than 1,000 locks is
   refused rather than listed in part.
3. **Failures** fail the listing. A remote that fails or answers
   malformed data gives `502`, never a shorter listing. A standalone
   proxy's remote without locking gives `404`, as before.
4. **Taking, verifying and releasing** locks stays at the hosted repository
   or remote that a checkout pushes to. Proxies and groups accept no
   uploads, and they answer these requests as before.

## Consequences

- `git lfs locks` through a proxy or group lists the locks held where the
  team pushes.
- A reader of a proxy sees the remote's lock paths and owner names, as they
  already see its objects.
- Each listing asks the remote again, and nothing about locks is cached.
