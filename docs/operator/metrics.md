# Read cratectl process metrics

The registry can expose Prometheus text metrics at `GET /metrics` on its
configured TLS listener. Configure a separate private metrics credential
for the deployment operator who scrapes the process.

```sh
(umask 077; openssl rand -hex 32 > "$METRICS_CREDENTIAL")
cratectld serve --config "$RUNTIME" --metrics-token-file "$METRICS_CREDENTIAL"
```

The private runtime JSON can also specify the credential's absolute path in
`metrics_token_file`. Restart the registry when replacing the file. Configure
the scraper to use verified TLS and the bearer credential file. The endpoint
requires this dedicated credential even when a caller already administers
a tenant.

```yaml
scrape_configs:
  - job_name: cratectl
    scheme: https
    metrics_path: /metrics
    authorization:
      credentials_file: /private/cratectl/metrics.token
    tls_config:
      ca_file: /private/cratectl/ca.crt
    static_configs:
      - targets: ['localhost:38443']
```

The metrics cover request outcomes, a request-duration histogram, active
handlers, body bytes read and written by the application, and transfer
admission use, capacity, and saturation refusals. The label sets are fixed.
They identify protocol groups and broad HTTP outcomes. The counters reset
with the registry process. Body totals reflect application I/O, and audit
or delivery receipts establish what a receiver actually obtained.

The Go runtime's memory and scheduler state is read at each scrape:

- `cratectl_go_heap_objects_bytes`: heap memory held by live objects and
  by objects not yet collected;
- `cratectl_go_heap_free_bytes`: heap memory the runtime holds free for
  reuse;
- `cratectl_go_heap_released_bytes`: heap memory returned to the operating
  system;
- `cratectl_go_memory_bytes`: all memory the runtime has mapped;
- `cratectl_go_goroutines`: live goroutines.

A process's resident size also counts memory the runtime keeps for reuse
and, on some systems, memory it returned that the kernel has not yet
reclaimed. Under a steady load, growth in the live heap or in goroutines
indicates a leak; growth in resident size alone does not.

Projection lag is read from the database at each scrape, across all tenants
and without naming any:

- `cratectl_projection_pending_events`: event projection jobs not yet
  applied by a worker;
- `cratectl_projection_lag_seconds`: the age of the oldest of them, 0 when
  projections are current;
- `cratectl_projection_backlog_readable`: 1 when the scrape read both, 0
  when the database did not answer within five seconds (the two gauges are
  then omitted).

Lag that keeps growing means no worker is running or one is failing; a
tenant administrator's `GET /api/v1/projections` shows that tenant's failed
jobs, and `POST /api/v1/projections/rebuild` requeues them. Projections
never gate downloads.

Operational health is read the same way, at each scrape and across all
tenants, naming none (ADR 0196):

- `cratectl_operations_health_readable`: 1 when the scrape read it, 0 when
  the database did not answer within five seconds (the gauges below are
  then omitted);
- `cratectl_replication_replicas`, `cratectl_replication_failing` (replicas
  and push sources whose last pass failed),
  `cratectl_replication_without_complete_pass` and
  `cratectl_replication_lag_seconds` (the age of the oldest last complete
  pass);
- `cratectl_replication_conflicts_open`: conflicts not decided as keep;
- `cratectl_intelligence_feeds`, `cratectl_intelligence_feeds_stale` (feeds
  whose current snapshot is older than their maximum age, or that have none)
  and `cratectl_intelligence_snapshot_age_seconds` (the oldest current
  snapshot's age);
- `cratectl_scans_unassessed`: scanned paths whose decision is unassessed,
  withheld wherever review is required;
- `cratectl_jobs_waiting{queue}`: jobs waiting to run in the events,
  integrity, journal, maintenance and replication queues, and `other`.

A growing replication lag or failing count means a replica cannot reach its
source; a stale feed leaves content it allowed unassessed until a newer
snapshot is imported; waiting jobs that keep growing mean too few workers.
The console's Replication and Intelligence pages show which repository or
feed.

A scrape reads counts from the database. With a million package versions in 100
tenants, a million jobs and a million integrity checks it took about 50 ms, and
less than a second while a busy machine served reads. Scrape every 15 seconds or
less often, with a timeout of at least 10 seconds.

## Cache, policy and tenant shares

These count the work of one process since it started (ADR 0241):

- `cratectl_cache_answers_total{answer}`: proxied paths by how they were
  answered. `hit` is a current copy and `stale` one past its time that the
  repository's policy permits. `revalidated` is a copy the upstream confirmed
  and `filled` one it sent. `absent` is a name the upstream lacks, and
  `absent_remembered` one answered from that memory. `withheld` was refused by
  policy, and `failed` had no answer. One request can need several paths.
- `cratectl_policy_withheld_total{reason}`: responses that withheld content
  because of policy: `denied`, `review_required`, `signature`,
  `checksum_authority` or `release`. A caller without permission is not
  counted here but as `auth_denied` in `cratectl_http_requests_total`.
- `cratectl_transfer_tenants` and `cratectl_transfer_largest_share`: tenants
  that hold transfer slots now, and the slots of the busiest one.
- `cratectl_transfer_share_limited_total`: requests refused although slots were
  free, because their tenant had its share. When
  `cratectl_transfer_rejected_total` grows and this does not, the server is
  full; when both grow, one tenant asks for more than its share.
- `cratectl_fills_in_flight` and `cratectl_fill_capacity`: upstream fetches in
  progress and their limit.
- `cratectl_storage_free_bytes`, `cratectl_storage_total_bytes` and
  `cratectl_storage_reserve_bytes`: the disk of this server's objects, and the free
  space below which [publications are refused](disk-space.md).

## Storage integrity and recovery

These are read from the database at each scrape, across all tenants. Every
server reports the same values, so take their maximum, not their sum:

- `cratectl_recovery_health_readable`: 1 when the scrape read them, 0 when the
  database did not answer within five seconds. The series below are then
  omitted;
- `cratectl_storage_damaged{finding}`: stored objects that a repository lists
  and whose latest integrity check found them `missing`, `corrupt` or
  `inconsistent`. Identical bytes in several repositories of a tenant are one
  object. A verified [repair](byte-repair.md) or a later clean check ends it.
  Without [recurring checks](recurring-integrity.md) damage stays unknown;
- `cratectl_integrity_schedules_blocked` and
  `cratectl_integrity_schedules_overdue`: recurring checks that stopped after an
  error, or are more than one interval late;
- `cratectl_jobs_failed{queue}`: jobs that ended without success and were not
  [redriven](jobs.md);
- `cratectl_jobs_abandoned`, `cratectl_retrievals_abandoned` and
  `cratectl_uploads_abandoned`: work whose process let its lease end. A worker
  resumes such a job, and the next request for the same path resumes such a
  fetch. Anything else needs a [reconciliation](recovery.md).

These conditions deserve an alert:

```yaml
groups:
  - name: cratectl
    rules:
      - alert: CratectlStorageDamaged
        expr: max by (finding) (cratectl_storage_damaged) > 0
      - alert: CratectlJobsFailed
        expr: max by (queue) (cratectl_jobs_failed) > 0
        for: 15m
      - alert: CratectlIntegrityChecksStopped
        expr: max(cratectl_integrity_schedules_blocked + cratectl_integrity_schedules_overdue) > 0
        for: 15m
      - alert: CratectlWorkAbandoned
        expr: max(cratectl_jobs_abandoned) > 0
        for: 15m
      - alert: CratectlHealthUnreadable
        expr: min(cratectl_recovery_health_readable) == 0
        for: 5m
```

## OpenTelemetry export

cratectld can export the same fixed series through OTLP/HTTP (JSON) to any
OpenTelemetry Collector or compatible backend, with or without the scrape
endpoint:

```sh
cratectld serve --config "$RUNTIME" \
  --otlp-metrics-endpoint https://collector.internal:4318/v1/metrics --otlp-interval 30s
```

`--otlp-metrics-file /var/lib/cratectl/otlp-metrics.jsonl` appends one
export request per line instead or as well; the Collector's `otlpjsonfile`
receiver reads that file. Counters are cumulative from process start, and
`service.instance.id` names the host and listener. Export failures are
logged and retried at the next interval. No vendor backend is required.

OTLP carries the projection gauges as `cratectl.projection.pending` and
`cratectl.projection.lag` (whole seconds), and the runtime gauges as
`cratectl.go.heap.objects`, `cratectl.go.heap.free`,
`cratectl.go.heap.released`, `cratectl.go.memory` and
`cratectl.go.goroutines`. The other series keep
their names with dots, such as `cratectl.cache.answers`,
`cratectl.policy.withheld` and `cratectl.storage.damaged`. All of them describe
the deployment and name no tenant.

## Request traces

cratectld can also export one span per sampled request
([ADR 0162](../adr/0162-request-traces-over-otlp.md)):

```sh
cratectld serve --config "$RUNTIME" \
  --otlp-traces-endpoint https://collector.internal:4318/v1/traces --otlp-trace-ratio 0.05
```

A span is named for the method and protocol group (`GET npm`) and carries
the method, status code, protocol group and outcome; it never names a path,
tenant, repository or package. Its work appears as child spans:
- `db.transaction`, for database transactions;
- `blob.read` and `blob.write`, for stored bytes;
- `upstream.request`, a client span for each round trip to an upstream.

A child span carries only that name and fails when its operation fails, or
when an upstream answers 5xx. A request records at most 64 child spans. A request with a sampled W3C `traceparent`
is always traced, in the caller's trace; one whose `traceparent` is not
sampled never is; other requests are traced at the ratio (default 0.01).
`--otlp-traces-file` appends one OTLP JSON traces request per line instead
or as well. At most 4096 spans wait between exports; when that buffer is
full the oldest are dropped and `cratectl_trace_spans_dropped_total` counts
them.

## Request event logs

`--otlp-logs-endpoint https://collector.internal:4318/v1/logs` (or
`--otlp-logs-file`) exports one log record for each request refused for
authorization (WARN), failed with a server error or aborted (ERROR), for
example `GET npm auth_denied (403)`, with the trace and span IDs when the
request was traced. Records carry the same fixed attributes as spans and
never a path, tenant, repository or package; use them to see refusal and
failure bursts, and the audit journal for who did what. At most 4096 records
wait between exports; `cratectl_log_records_dropped_total` counts any
dropped.
