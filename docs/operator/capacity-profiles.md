# Capacity profiles

GOAL section 17 defines three reproducible profiles. `scripts/profile_standard.py`
builds each profile's dataset and measures it. Targets are never adjusted
to fit a run, and unfavourable samples are kept.

| Profile | Application hosts | Dataset | Clients |
| --- | --- | --- | --- |
| Small | 1 node, 2 vCPU, 4 GiB, local SSD | 100,000 versions, 10 tenants | 50 concurrent |
| Standard | 1 node, 8 vCPU, 32 GiB, fast local SSD or a declared object store | 1,000,000 versions, 100 tenants, mixed sizes | as needed for 1,000 requests/s |
| Large | at least 3 independent serving nodes, each 16 vCPU and 64 GiB | 10,000,000 versions, 1,000 tenants | 1,000 concurrent |

## Targets

Standard profile, on the declared network:

- warm authorized metadata resolution: 1,000 requests/s, p95 < 100 ms,
  p99 < 250 ms;
- large-object transfer: at least 80% of an equivalent direct HTTP path to
  the same storage backend;
- memory bounded by buffers, concurrency and metadata budgets: streaming a
  10 GiB object must not grow memory in proportion to a 1 GiB one;
- a 24-hour mixed soak (`scripts/soak.py`) with no unexplained errors,
  corruption, unbounded backlog, tenant starvation or resource growth.

Large profile: the same latency and success targets at 1,000 concurrent
clients spread over all tenants. Throughput must scale with serving nodes
until the database is the limit, and the database's own HA and capacity
must be declared.

## Sizing the large profile

Measured on one workstation (see the QUAL.LARGE-PROFILE evidence), the
dataset needs about 730 MB of PostgreSQL storage per million version
records. 10 million records therefore need about 7.5 GB, plus indexes'
growth, WAL and backups. Provision:

- **PostgreSQL:** a dedicated primary with 16 vCPU, 64 GiB, 200 GB of NVMe,
  a synchronous standby for failover, and connection capacity for every
  node's pool (64 per node by default).
- **Object store:** an S3-compatible bucket in the same region with
  versioning, sized for the content plus versions.
- **Serving nodes:** three or more, each 16 vCPU and 64 GiB, behind a load
  balancer, sharing the database, bucket and pagination secret (ADR 0146).
- **Load generators:** separate hosts able to sustain 1,000 concurrent
  clients, so the generators are not measured instead of cratectl.

This capacity is not available on the development workstation, which is
shared and runs every tier on one host. Large-profile qualification waits
for it, while the dataset and harness are ready.

## Run

```bash
python3 -I scripts/profile_standard.py --bin ./bin --vegeta /path/to/vegeta --report standard.json
python3 -I scripts/profile_standard.py --bin ./bin --vegeta /path/to/vegeta --report large.json \
  --tenants 1000 --versions-per-tenant 10000 --skip-large
```
