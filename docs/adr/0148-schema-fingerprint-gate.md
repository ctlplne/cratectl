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

## Amendment (2026-12-17)

A `LANGUAGE sql` function is planned again on every call. With the gate on
every transaction, that planning cost about half of the fingerprint's
time.

- **PL/pgSQL body.** `schema_fingerprint()` keeps the same query but runs
  it from PL/pgSQL, which keeps the plan for the session. Its output is
  identical.
- **Measured cost.** Measured interleaved on the shared workstation, a call
  fell from 1.13 ms to 0.65 ms (median).
- **Throughput.** Warm authorized HEADs at 200 records and 8 clients rose
  from about 390–660 to about 640–720 requests a second.
- **Gate check.** The gate now also requires the function's language to be
  plpgsql, alongside its exact body, owner and settings.
- **Contract unchanged.** Drift still fails the very next transaction.

Generic, Maven, npm, Go, Composer, Bazel, Puppet, Chef and CocoaPods reads
no longer look the repository up a second time. They serve from the request's
own read, and the response guard still binds the source revision. A repository request now also authenticates its token and reads its
repository in one transaction, scoped by the credential's tenant as before.
A credential failure still answers 401 first, and directory sign-ins keep
the separate steps. A warm read now takes three gated transactions instead
of five. ADR 0199 takes a warm hosted read the verified-read cache vouches for down to two: its own selection, made at the request's source snapshot, stands in for the response guard when nothing was hashed.
