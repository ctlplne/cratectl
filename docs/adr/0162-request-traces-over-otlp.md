# 0162: Request traces and event logs over OTLP

Status: accepted. Local macOS ARM64 evidence with the pinned stock
OpenTelemetry Collector (contrib 0.167.0); no Linux replay yet.

## Problem

cratectld exports fixed process metrics over OTLP/HTTP JSON but no traces,
so an operator could not follow one client request through a collector
alongside the rest of their estate. Traces must not leak what metrics keep
out: request paths name tenants, repositories and packages.

## Decision

1. **One span per sampled request.** The metrics wrapper records a SERVER
   span for each sampled request. Its name is the method and fixed protocol
   group (`GET npm`), never a path, tenant, repository or package. Its
   attributes are `http.request.method`, `http.response.status_code`,
   `cratectl.protocol` and `cratectl.outcome`, the same fixed sets the
   metrics use. A server error or an aborted request is an error span.
2. **W3C context, parent-based sampling.** A request carrying exactly one
   valid `traceparent` (version 00, non-zero IDs) joins that trace with the
   caller's span as parent and follows its sampled flag. Other requests are
   sampled at `--otlp-trace-ratio` (default 0.01). Trace and span IDs come
   from `internal/crypto`.
3. **Bounded and drained.** Spans wait in a buffer of at most 4096 until the
   next export, which drains it; when it is full the oldest span is dropped
   and `cratectl_trace_spans_dropped_total` counts it. A failed export drops
   that batch.
4. **Event logs.** With `--otlp-logs-endpoint` or `--otlp-logs-file`, each
   request refused for authorization (WARN), failed with a server error or
   aborted (ERROR) also yields one log record with the same fixed attributes,
   a body such as `GET npm auth_denied (403)`, and the trace and span IDs when
   the request was traced. Successful and other client-error requests are not
   logged. The buffer, its bound of 4096 and
   `cratectl_log_records_dropped_total` work as for spans.
5. **Child spans.** A traced request's own work records child spans of
   its span: each database transaction (`db.transaction`), blob read and
   write (`blob.read`, `blob.write`) and upstream round trip
   (`upstream.request`, a client span ending when the response headers
   arrive). A child span is marked failed when its operation fails, or an
   upstream answers 5xx.

   Children carry only their fixed name and kind, never request data. A
   request records at most 64 of them, and further ones are counted as
   dropped. `internal/spans` carries the recorder in the request context,
   with only the standard library. The store, blob and upstream layers
   therefore gain no telemetry dependency, and untraced work pays one
   context lookup.
6. **Export.** `--otlp-traces-endpoint` and `--otlp-logs-endpoint` post one
   OTLP/HTTP JSON request per interval and the `-file` flags append one per
   line, with or without metrics export. No vendor SDK or backend is
   required.

## Consequences

- Operators can correlate a client's trace with cratectl's handling of the
  request, without paths or tenant names leaving the process.
- Child spans are flat: all are children of the request span, so a fill's
  upstream request is not nested inside the transaction that admitted it.
  Background work, such as the worker's, records no spans. Event logs name
  only fixed classes, so they show
  refusal and failure bursts, not which package or tenant was involved; the
  audit journal remains the record of who did what.
