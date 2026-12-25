# Clustered serving

Run several `cratectld serve` nodes behind a load balancer (ADR 0146). Every
node must use:

- the same database (`CRATECTL_DSN`, nonowner runtime role);
- the same `--object-store-config` bucket, which holds every object;
- the same `--pagination-key-file`, distributed privately. It seals listing
  cursors, download grants and sign-in ceremonies.

Each node keeps its own `--objects` directory as a verified cache; it can
be lost and is restored from the bucket on demand. Run `cratectld worker`
processes anywhere; they take jobs by lease.

Behaviour to expect:

- **Node failure:** other nodes keep serving and accepting writes. No
  acknowledged publication is lost. Leases held by the failed node expire
  (see `--proxy-lease`).
- **Bucket outage:** publication fails on every node until the bucket
  returns. Cached content stays served; uncached content is refused.
- **Database outage:** every node answers `503` and accepts nothing until the
  database returns. `/health/ready` says so, so the load balancer takes out a node
  that alone has lost its way to the database.
- **Silence:** a dependency that keeps its connections open and answers nothing is
  given up after about 13 seconds for a database of two servers, and 30 seconds for
  the bucket ([ADR 0262](../adr/0262-silent-dependencies.md)). Put `connect_timeout` into the DSN for a
  shorter wait.
- **A lost answer:** a client that does not know whether its change happened sends it
  again with the same `Idempotency-Key`, to any node. It gets the first answer.
- **Sign-in:** OIDC, SAML and passkey sign-ins may start on one node and
  finish on another. Each challenge is accepted once cluster-wide.

High availability also depends on the database's and bucket's own HA. A
cluster on one host does not protect against host failure.

## Upgrade one server at a time

Releases with the same database schema can run side by side, so a cluster is upgraded
without an interruption:

1. Compare the schema: `cratectld migrate --plan` of the new release lists no migration.
2. Stop one server with `SIGTERM`. It finishes the requests that it has begun.
3. Start the new release on it and wait until `/health/ready` answers `200`.
4. Go on with the next server, and then with the workers.

A server can go back to the former release in the same way. The load balancer has to send
a request that a stopping server did not take to another one. Repeating a publication with
the same bytes is safe, and so is repeating a change with its `Idempotency-Key`.

A release with a new schema needs a short [maintenance](schema-upgrades.md): stop the
servers and workers, migrate, and start the new release.

## Fail the database over

Run a standby of PostgreSQL that confirms every commit, on another host:

```sql
ALTER SYSTEM SET synchronous_standby_names = 'two';
SELECT pg_reload_conf();
```

`two` is the `application_name` in the standby's `primary_conninfo`. Name both servers
to every node and worker. They look for the one that takes changes:

```
CRATECTL_DSN=postgres://cratectl_app@db-one:5432,db-two:5432/cratectl?sslmode=verify-full&target_session_attrs=read-write
```

When the first server is lost, promote the standby with `pg_ctl promote`, or let your own
failover tool do so. Nodes and workers find it by themselves, and nothing that was
acknowledged is missing. Clear `synchronous_standby_names` on the promoted server until
it has a standby of its own, since commits wait for one otherwise.

Never start the lost server as it was. Two servers that both take changes have two
histories, and the nodes would use either. Make it a standby of the new one first:

```sh
pg_rewind --target-pgdata="$PGDATA" --source-server="host=db-two user=postgres dbname=postgres"
touch "$PGDATA/standby.signal"
```

Then point its `primary_conninfo` at the new server and start it. `pg_rewind` needs
`wal_log_hints = on` or data checksums, set before the loss.
