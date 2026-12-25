# 0262. Databases and buckets that fall silent

Status: accepted. Extends ADR 0146.

## Problem

A dependency that refuses connections fails at once. One that keeps the connection
open and says nothing does not: a network that drops packets, a frozen machine, a
proxy in between that has lost its server. A request to a node with such a bucket
hung for up to two hours, and one with such a database until the operating system
gave up. The node said that it was not ready, so a load balancer took it out, but
the requests that it held were lost to their clients.

## Decision

1. A connection to the database is given up after 5 seconds for each server of the
   DSN, unless the DSN sets `connect_timeout`. An idle connection is tried before
   use and given up after 3 seconds, and then all idle ones are. A connection that
   brings nothing for 40 seconds during a statement is given up. The database itself
   ends every statement of the runtime after 30 seconds.
2. A request to the bucket is given up when no byte moves for 30 seconds. After the
   last byte of an upload the store has more time, one second for each 8 MiB, to
   write the object or to join its parts.
3. The caller gets `503 dependency_failure` as with a dependency that is down.
   Nothing is recorded as done.

## Consequences

- A slow transfer is not cut off, only a silent one.
- A bucket that needs more than 30 seconds before it answers small requests cannot
  be used.
