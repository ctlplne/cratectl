# 0254. Make every management change repeatable, and describe every operation

Status: accepted. Extends ADR 0001 and ADR 0013.

## Problem

The goal says that management changes accept an `Idempotency-Key` and return
the original result on replay. 41 of them read no key at all, although the Go
client, the console, `cratectl edge-sync` and the scan agent sent one. A client
that lost an answer and asked again made the change a second time: two journal
records, a second set of scans, a second replication run. When another change
had come between, the repeat undid it. For some operations the repeat of a
change that had worked was answered with 409 or 404.

16 operations and 25 request bodies were missing from `api/openapi.yaml`, and
nothing compared the description with the server.

## Decision

1. A management change happens in one transaction with its journal record. The
   answer that the client gets is recorded there too, under the caller's key and
   a fingerprint of the request: its method, path, query and exact bytes.
2. A request that repeats a key with the same bytes gets that answer with
   `Idempotent-Replayed: true`, from any daemon and after a restart. It writes
   nothing.
3. A key that comes with another request is refused with 409
   `idempotency_key_reused`. That is not the conflict that an operation itself
   may report.
4. The caller's permission is checked before a recorded answer is shown. Who has
   lost the role or the grant since then gets the refusal that a new request
   would get.
5. A refused or failed request records nothing and leaves the key free.
6. The key stays optional where it was. Operations that required one still do.
   An empty header counts as none.
7. A replication run or push is many transactions. Its last one records the
   summary as the answer. A repeat looks for it before the work begins.
8. `api/openapi.yaml` is part of the server, which serves it to every signed-in
   caller at `GET /api/v1/openapi.yaml`. A path that it does not describe is
   answered with 404, and a method that it does not describe with 405 and
   `Allow`. An operation therefore cannot exist without its description.

## Operations without a key

Previews and the audit of an object store change nothing. A WebAuthn ceremony
and a workload's token exchange give a new secret each time, which may not be
stored to be shown again. The replication ingest protocol has its own lease and
its own digests.

## Consequences

- An answer is kept like every mutation record. Nothing deletes them.
- A client may no longer send a key twice for different changes and have both
  happen. Clients that made keys from the time or at random are not affected.
- The journal of a promotion that was refused is a change of its own. It takes
  neither the key nor the answer of the request.
- Requests to a misspelled management path get 404 instead of the refusal of
  the area that the path begins with.
