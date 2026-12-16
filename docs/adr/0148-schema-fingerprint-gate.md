# 0148: Re-validate the schema only when its fingerprint changes

Status: accepted. Local macOS ARM64 evidence; no Linux replay yet.

## Problem

Every runtime transaction ran the full schema check: the schema_state
contract, forced row-level security on every tenant table, grants, the
SECURITY DEFINER functions, and the runtime role's safety. Under the
standard profile's load (1,000,000 version records, 100 tenants) that
check took 50–140 ms per transaction. It limited metadata resolution to
about 40 requests a second, far below GOAL section 17's 1,000 a second.
The check is deliberate: tests require drift made outside migrations (a
weakened policy, a superuser runtime role, a missing ledger) to fail the
very next transaction.

## Decision

1. **Fingerprint.** `cratectl.schema_fingerprint()` (SECURITY DEFINER)
   returns, for each covered set, its row count and the sum of its row
   versions (`xmin`). The sets are:
   - relations in the cratectl schemas (which covers RLS flags, ACLs,
     owners, columns through relation rewrites, and indexes);
   - their policies, functions and triggers;
   - the two namespaces;
   - the migration ledger;
   - the session role's attributes and memberships.

   Any insert, update or delete in them changes the fingerprint.
2. **Gate.** Each runtime transaction still takes the shared schema lock,
   then reads the fingerprint together with the fingerprint function's own
   row version and exact definition. The full check runs whenever that key
   differs from the last one that passed. If the function was replaced the
   key changes, and a function with another definition yields no key, so
   the full check runs every time. A fingerprint that cannot be read means
   an incompatible schema, and the transaction fails closed.
3. **Contract unchanged.** Drift is still detected at the next
   transaction; the schema drift and runtime-role drift suites pass
   unchanged.

## Consequences

An unchanged schema costs one aggregate catalog query per transaction
(about 0.03–2 ms) instead of 50–140 ms. On a shared, loaded workstation,
metadata resolution rose from about 40 to about 280 requests a second at
100 % success. The standard-profile target still needs a dedicated, sized
host and further per-request work.
