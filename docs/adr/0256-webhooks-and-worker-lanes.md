# 0256. Send every kind of change to webhooks, and let no work wait for another

Status: accepted. Extends ADR 0159 and ADR 0013.

## Problem

The goal asks for webhooks that follow mutations. An endpoint could receive two
kinds of event: emergency access and quarantined content. Whoever wanted to act
on a publication or a release had to poll the journal.

The deliveries shared the worker's event lane with the projections that the
activity index needs. A receiver that did not answer held a slot of that lane
for each attempt, so one tenant's webhook could delay the index of every tenant.

The integrity lane had the same fault. It took its jobs in the order of their
request. A migration can publish for hours faster than its content is verified,
and an inventory, a repair or a reclamation that somebody asked for waited behind
all of those checks. The goal says that traffic, security analysis, indexing,
garbage collection and migrations must not starve one another.

## Decision

1. An endpoint selects from every kind of journal record: by its name, by a
   family such as `release.*`, or by an ending such as `*.published`. It can be
   limited to some repositories. A selection that no event can meet is refused,
   against a list of kinds that a test compares with the source.
2. The records of jobs and of endpoints themselves cannot be selected. A
   delivery makes such records and would announce itself for ever.
3. Each delivery is still recorded in the transaction of its change. A refused
   change announces nothing, and a repeated request announces nothing again.
4. The message has the actor and the record's data. Data above 64 KiB is left
   out, with `data_omitted`; the journal has it under the message's sequence.
5. Workers have five lanes for the three queues. Deliveries have one beside the
   projections, with `--delivery-concurrency` slots. Sweeps, inventories, repairs
   and reclamations have one beside the checks of new content, with
   `--storage-concurrency` slots. A queue's limit of running jobs applies to each
   of its lanes. One attempt of a delivery lasts at most ten seconds.
6. In every lane of a worker that serves several tenants, the last free slot
   goes only to a tenant that holds none. One tenant's slow jobs therefore leave
   room for the others when the lane has more than one slot.

## Consequences

- Deliveries count towards the capacity of the events queue, like projections.
  When it is full, changes are refused with 503 `durable_queue_full`. A receiver
  that is down for long uses up the attempts of each delivery, which then ends
  as `failed` and no longer counts.
- Every change now reads the tenant's endpoints, at most 16 rows.
- Deliveries can arrive twice or out of order. A receiver compares the key and
  the sequence.
- Renaming a kind of journal record breaks selections of it.
