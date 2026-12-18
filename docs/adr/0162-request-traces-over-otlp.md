# 0162: Request traces over OTLP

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
4. **Export.** `--otlp-traces-endpoint` posts an OTLP/HTTP JSON traces
   request per interval and `--otlp-traces-file` appends one per line, with
   or without metrics export. No vendor SDK or backend is required.

## Consequences

- Operators can correlate a client's trace with cratectl's handling of the
  request, without paths or tenant names leaving the process.
- Spans cover the HTTP request only; database, storage and upstream calls
  are not yet child spans, and logs are not exported over OTLP.
