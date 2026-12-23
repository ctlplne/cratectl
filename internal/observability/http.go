// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	runtimemetrics "runtime/metrics"
	"slices"
	"strings"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/spans"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32,256}$`)

var protocols = [...]string{"management", "files", "npm", "pypi", "oci", "nuget", "go", "health", "console", "other", "cargo"}
var outcomes = [...]string{"success", "redirect", "auth_denied", "client_error", "server_error", "aborted"}
var upperBounds = [...]time.Duration{
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond,
	time.Second, 5 * time.Second, 30 * time.Second,
}

type traffic struct {
	requests [len(outcomes)]uint64
	buckets  [len(upperBounds)]uint64
	active   uint64
	count    uint64
	received uint64
	sent     uint64
	seconds  float64
}

type Metrics struct {
	next  http.Handler
	token crypto.TokenDigest
	// scrape is false when only OTLP export is configured: /metrics then
	// reaches the registry handler like any other path.
	scrape    bool
	started   time.Time
	admission func() (inUse, capacity int, rejected uint64)
	mu        sync.Mutex
	protocols [len(protocols)]traffic
	// projection reads the installation's projection backlog, when set.
	projection ProjectionBacklog
	// health reads the installation's operational state, when set.
	health OperationsHealthReader
	// recovery reads the installation's damage and unfinished recovery, when set.
	recovery RecoveryHealthReader
	// registry reads this process's cache answers and slot shares, when set.
	registry func() RegistryActivity
	// withheld counts responses by the policy reason they withheld content for.
	withheld [len(withheldReasons)]uint64
	// trace holds sampled request spans when tracing is enabled.
	trace *tracer
	// logs holds refusal and failure events when logs are enabled.
	logs *logBuffer
}

// ProjectionBacklog reads pending event projection jobs across tenants and
// the age in seconds of the oldest.
type ProjectionBacklog func(context.Context) (pending int64, lagSeconds float64, err error)

// SetProjectionBacklog adds projection lag to the exported series.
func (m *Metrics) SetProjectionBacklog(read ProjectionBacklog) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.projection = read
}

// projectionBacklog reads the backlog within five seconds. configured is
// false when no reader is set; readable is false when the read failed.
func (m *Metrics) projectionBacklog() (pending int64, lagSeconds float64, configured, readable bool) {
	m.mu.Lock()
	read := m.projection
	m.mu.Unlock()
	if read == nil {
		return 0, 0, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pending, lagSeconds, err := read(ctx)
	return pending, lagSeconds, true, err == nil && pending >= 0 && lagSeconds >= 0
}

// OperationsHealth is the installation's operational state across tenants
// (ADR 0196): replicas, replication conflicts, intelligence feeds, content
// awaiting assessment and waiting jobs. It names no tenant.
type OperationsHealth struct {
	Replicas, ReplicasFailing, ReplicasWithoutPass int64
	ReplicationLagSeconds                          float64
	ReplicationConflicts                           int64
	Feeds, FeedsStale                              int64
	FeedAgeSeconds                                 float64
	ScansUnassessed                                int64
	Queues                                         map[string]int64
}

// OperationsHealthReader reads the operational state.
type OperationsHealthReader func(context.Context) (OperationsHealth, error)

// SetOperationsHealth adds the operational state to the exported series.
func (m *Metrics) SetOperationsHealth(read OperationsHealthReader) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.health = read
}

// healthQueues are the job queues reported by name; any other is "other",
// so the label set stays fixed.
var healthQueues = []string{"events", "integrity", "journal", "maintenance", "replication", "other"}

// operationsHealth reads the state within five seconds. configured is false
// when no reader is set; readable is false when the read failed.
func (m *Metrics) operationsHealth() (OperationsHealth, bool, bool) {
	m.mu.Lock()
	read := m.health
	m.mu.Unlock()
	if read == nil {
		return OperationsHealth{}, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, err := read(ctx)
	if err != nil || h.ReplicationLagSeconds < 0 || h.FeedAgeSeconds < 0 {
		return OperationsHealth{}, true, false
	}
	waiting := map[string]int64{}
	for queue, n := range h.Queues {
		if !slices.Contains(healthQueues, queue) {
			queue = "other"
		}
		waiting[queue] += n
	}
	h.Queues = waiting
	return h, true, true
}

// runtimeGauges are the Go runtime's memory and scheduler gauges, read with
// runtime/metrics, which does not stop the process. A process's resident
// size counts memory the runtime keeps for reuse and, on some systems,
// memory it returned that the kernel has not yet reclaimed; these separate
// live heap from both, so growth in one can be told from growth in the
// other.
func runtimeGauges() []struct {
	name, help, unit string
	value            float64
} {
	samples := []runtimemetrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/sched/goroutines:goroutines"},
	}
	runtimemetrics.Read(samples)
	value := func(s runtimemetrics.Sample) float64 {
		if s.Value.Kind() == runtimemetrics.KindUint64 {
			return float64(s.Value.Uint64())
		}
		return 0
	}
	return []struct {
		name, help, unit string
		value            float64
	}{
		{"go_heap_objects_bytes", "Heap memory held by live objects and objects not yet collected.", "By", value(samples[0])},
		{"go_heap_free_bytes", "Heap memory the Go runtime holds free for reuse.", "By", value(samples[1])},
		{"go_heap_released_bytes", "Heap memory the Go runtime has returned to the operating system.", "By", value(samples[2])},
		{"go_memory_bytes", "All memory the Go runtime has mapped, including heap memory it returned.", "By", value(samples[3])},
		{"go_goroutines", "Live goroutines.", "{goroutine}", value(samples[4])},
	}
}

// healthGauges are the operational gauges with their help text, in order.
func healthGauges(h OperationsHealth) []struct {
	name, help string
	value      float64
} {
	return []struct {
		name, help string
		value      float64
	}{
		{"replication_replicas", "Repositories configured as replicas, across tenants.", float64(h.Replicas)},
		{"replication_failing", "Replicas and push sources whose last pass failed.", float64(h.ReplicasFailing)},
		{"replication_without_complete_pass", "Replicas that never completed a pass.", float64(h.ReplicasWithoutPass)},
		{"replication_lag_seconds", "Age of the oldest last complete replication pass; 0 without one.", h.ReplicationLagSeconds},
		{"replication_conflicts_open", "Replication conflicts not decided as keep.", float64(h.ReplicationConflicts)},
		{"intelligence_feeds", "Configured intelligence feeds.", float64(h.Feeds)},
		{"intelligence_feeds_stale", "Feeds whose current snapshot is older than their maximum age, or that have none.", float64(h.FeedsStale)},
		{"intelligence_snapshot_age_seconds", "Age of the oldest current feed snapshot; 0 without one.", h.FeedAgeSeconds},
		{"scans_unassessed", "Scanned paths whose decision is unassessed, withheld where review is required.", float64(h.ScansUnassessed)},
	}
}

func NewHTTP(next http.Handler, token []byte, admission func() (int, int, uint64)) (*Metrics, error) {
	if next == nil || admission == nil {
		return nil, errors.New("metrics requires a registry handler and admission counters")
	}
	value := bytes.TrimSpace(token)
	if !tokenPattern.Match(value) {
		return nil, errors.New("metrics token must be a private 32–256 character base64url value")
	}
	return &Metrics{next: next, token: crypto.DigestToken(value), scrape: true, admission: admission, started: time.Now()}, nil
}

// NewCollector counts the same fixed series without a scrape endpoint, for
// deployments that only export OTLP.
func NewCollector(next http.Handler, admission func() (int, int, uint64)) (*Metrics, error) {
	if next == nil || admission == nil {
		return nil, errors.New("metrics requires a registry handler and admission counters")
	}
	return &Metrics{next: next, admission: admission, started: time.Now()}, nil
}

func protocol(path string) int {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	switch first {
	case "api":
		return 0
	case "r":
		return 1
	case "npm":
		return 2
	case "pypi":
		return 3
	case "v2":
		return 4
	case "nuget":
		return 5
	case "go":
		return 6
	case "health":
		return 7
	case "console", "":
		return 8
	case "cargo":
		return 10
	default:
		return 9
	}
}

func outcome(status int, completed bool) int {
	if !completed {
		return 5
	}
	switch {
	case status == 0 || status >= 200 && status < 300:
		return 0
	case status >= 300 && status < 400:
		return 1
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return 2
	case status >= 400 && status < 500:
		return 3
	default:
		return 4
	}
}

type requestBody struct {
	io.ReadCloser
	bytes uint64
}

func (b *requestBody) Read(output []byte) (int, error) {
	n, err := b.ReadCloser.Read(output)
	b.bytes += uint64(n)
	return n, err
}

type responseBody struct {
	http.ResponseWriter
	status   int
	bytes    uint64
	withheld string
}

// PolicyWithheld records that policy, not permissions, refused the content.
func (w *responseBody) PolicyWithheld(reason string) { w.withheld = reason }

func (w *responseBody) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseBody) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if status >= 200 && w.status == 0 {
		w.status = status
	}
}

func (w *responseBody) Write(value []byte) (int, error) {
	n, err := w.ResponseWriter.Write(value)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.bytes += uint64(n)
	return n, err
}

// ReadFrom passes a body copy to the underlying writer. io.Copy, and so
// http.ServeContent, reaches net/http's sendfile path for a stored file only
// when the writer it is given is itself an io.ReaderFrom.
func (w *responseBody) ReadFrom(src io.Reader) (int64, error) {
	var n int64
	var err error
	if inner, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err = inner.ReadFrom(src)
	} else {
		n, err = io.Copy(struct{ io.Writer }{w.ResponseWriter}, src)
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.bytes += uint64(n)
	return n, err
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/metrics" && m.scrape {
		m.serveScrape(w, r)
		return
	}
	lane := protocol(r.URL.Path)
	m.mu.Lock()
	m.protocols[lane].active++
	m.mu.Unlock()
	start := time.Now()
	response := &responseBody{ResponseWriter: w}
	body := &requestBody{ReadCloser: r.Body}
	if r.Body != nil && r.Body != http.NoBody {
		observed := *r
		observed.Body = body
		r = &observed
	}
	completed := false
	traceSpan, traced := m.beginSpan(r)
	defer func() {
		elapsed := time.Since(start)
		m.mu.Lock()
		if traced {
			traceSpan.end, traceSpan.lane, traceSpan.outcome, traceSpan.status = time.Now(), lane, outcome(response.status, completed), response.status
			m.finishSpan(traceSpan)
		}
		m.recordEvent(logRecord{at: time.Now(), method: r.Method, lane: lane, outcome: outcome(response.status, completed), status: response.status,
			trace: traceSpan.trace, span: traceSpan.id})
		if n := slices.Index(withheldReasons[:], response.withheld); n >= 0 {
			m.withheld[n]++
		}
		current := &m.protocols[lane]
		current.active--
		current.count++
		current.requests[outcome(response.status, completed)]++
		current.received += body.bytes
		if r.Method != http.MethodHead {
			current.sent += response.bytes
		}
		current.seconds += elapsed.Seconds()
		for i, ceiling := range upperBounds {
			if elapsed <= ceiling {
				current.buckets[i]++
				break
			}
		}
		m.mu.Unlock()
	}()
	if traced {
		r = r.WithContext(spans.With(r.Context(), &requestSpans{m: m, trace: traceSpan.trace, parent: traceSpan.id}))
	}
	m.next.ServeHTTP(response, r)
	completed = true
}

func (m *Metrics) serveScrape(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	headers := r.Header.Values("Authorization")
	token := ""
	if len(headers) == 1 && len(headers[0]) <= 263 {
		scheme, value, found := strings.Cut(headers[0], " ")
		if found && strings.EqualFold(scheme, "Bearer") {
			token = value
		}
	}
	if r.TLS == nil || len(token) < 32 || !m.token.Matches(token) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "A TLS metrics credential is required.", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Use GET to read metrics.", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Read metrics without query parameters.", http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	snapshot := m.protocols
	m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	body := &strings.Builder{}
	body.Grow(32 << 10)
	fmt.Fprintln(body, "# HELP cratectl_http_requests_total Completed or aborted HTTP requests by fixed protocol and outcome.")
	fmt.Fprintln(body, "# TYPE cratectl_http_requests_total counter")
	for i, name := range protocols {
		for j, status := range outcomes {
			fmt.Fprintf(body, "cratectl_http_requests_total{protocol=%q,outcome=%q} %d\n", name, status, snapshot[i].requests[j])
		}
	}
	fmt.Fprintln(body, "# HELP cratectl_http_request_duration_seconds Time spent handling a request.")
	fmt.Fprintln(body, "# TYPE cratectl_http_request_duration_seconds histogram")
	for i, name := range protocols {
		samples := snapshot[i]
		var cumulative uint64
		for j, ceiling := range upperBounds {
			cumulative += samples.buckets[j]
			fmt.Fprintf(body, "cratectl_http_request_duration_seconds_bucket{protocol=%q,le=%q} %d\n", name,
				fmt.Sprint(ceiling.Seconds()), cumulative)
		}
		fmt.Fprintf(body, "cratectl_http_request_duration_seconds_bucket{protocol=%q,le=\"+Inf\"} %d\n", name, samples.count)
		fmt.Fprintf(body, "cratectl_http_request_duration_seconds_sum{protocol=%q} %g\n", name, samples.seconds)
		fmt.Fprintf(body, "cratectl_http_request_duration_seconds_count{protocol=%q} %d\n", name, samples.count)
	}
	fmt.Fprintln(body, "# HELP cratectl_http_request_body_bytes_total Bytes read by application request handlers.")
	fmt.Fprintln(body, "# TYPE cratectl_http_request_body_bytes_total counter")
	for i, name := range protocols {
		fmt.Fprintf(body, "cratectl_http_request_body_bytes_total{protocol=%q} %d\n", name, snapshot[i].received)
	}
	fmt.Fprintln(body, "# HELP cratectl_http_response_body_bytes_total Body bytes written by HTTP handlers.")
	fmt.Fprintln(body, "# TYPE cratectl_http_response_body_bytes_total counter")
	for i, name := range protocols {
		fmt.Fprintf(body, "cratectl_http_response_body_bytes_total{protocol=%q} %d\n", name, snapshot[i].sent)
	}
	fmt.Fprintln(body, "# HELP cratectl_http_requests_in_flight Current application request handlers.")
	fmt.Fprintln(body, "# TYPE cratectl_http_requests_in_flight gauge")
	for i, name := range protocols {
		fmt.Fprintf(body, "cratectl_http_requests_in_flight{protocol=%q} %d\n", name, snapshot[i].active)
	}
	inUse, capacity, rejected := m.admission()
	fmt.Fprintf(body, "# HELP cratectl_transfer_admitted Current admitted registry requests.\n# TYPE cratectl_transfer_admitted gauge\ncratectl_transfer_admitted %d\n", inUse)
	fmt.Fprintf(body, "# HELP cratectl_transfer_capacity Configured registry admission slots.\n# TYPE cratectl_transfer_capacity gauge\ncratectl_transfer_capacity %d\n", capacity)
	fmt.Fprintf(body, "# HELP cratectl_transfer_rejected_total Registry requests refused because no admission slot was free for their tenant.\n# TYPE cratectl_transfer_rejected_total counter\ncratectl_transfer_rejected_total %d\n", rejected)
	for _, g := range runtimeGauges() {
		fmt.Fprintf(body, "# HELP cratectl_%s %s\n# TYPE cratectl_%s gauge\ncratectl_%s %.0f\n", g.name, g.help, g.name, g.name, g.value)
	}
	writeSeries(body, m.activitySeries())
	if dropped, logging := m.droppedLogRecords(); logging {
		fmt.Fprintf(body, "# HELP cratectl_log_records_dropped_total Request event log records dropped because the export buffer was full.\n# TYPE cratectl_log_records_dropped_total counter\ncratectl_log_records_dropped_total %d\n", dropped)
	}
	if dropped, tracing := m.droppedSpans(); tracing {
		fmt.Fprintf(body, "# HELP cratectl_trace_spans_dropped_total Sampled request spans dropped because the export buffer was full.\n# TYPE cratectl_trace_spans_dropped_total counter\ncratectl_trace_spans_dropped_total %d\n", dropped)
	}
	if pending, lag, configured, readable := m.projectionBacklog(); configured {
		state := 0
		if readable {
			state = 1
		}
		fmt.Fprintf(body, "# HELP cratectl_projection_backlog_readable Whether this scrape read the projection backlog.\n# TYPE cratectl_projection_backlog_readable gauge\ncratectl_projection_backlog_readable %d\n", state)
		if readable {
			fmt.Fprintf(body, "# HELP cratectl_projection_pending_events Event projection jobs not yet applied, across tenants.\n# TYPE cratectl_projection_pending_events gauge\ncratectl_projection_pending_events %d\n", pending)
			fmt.Fprintf(body, "# HELP cratectl_projection_lag_seconds Age of the oldest event awaiting projection; 0 when projections are current.\n# TYPE cratectl_projection_lag_seconds gauge\ncratectl_projection_lag_seconds %g\n", lag)
		}
	}
	if h, configured, readable := m.operationsHealth(); configured {
		state := 0
		if readable {
			state = 1
		}
		fmt.Fprintf(body, "# HELP cratectl_operations_health_readable Whether this scrape read the operational health.\n# TYPE cratectl_operations_health_readable gauge\ncratectl_operations_health_readable %d\n", state)
		if readable {
			for _, g := range healthGauges(h) {
				fmt.Fprintf(body, "# HELP cratectl_%s %s\n# TYPE cratectl_%s gauge\ncratectl_%s %g\n", g.name, g.help, g.name, g.name, g.value)
			}
			fmt.Fprintln(body, "# HELP cratectl_jobs_waiting Jobs waiting to run, by queue, across tenants.")
			fmt.Fprintln(body, "# TYPE cratectl_jobs_waiting gauge")
			for _, queue := range healthQueues {
				fmt.Fprintf(body, "cratectl_jobs_waiting{queue=%q} %d\n", queue, h.Queues[queue])
			}
		}
	}
	if h, configured, readable := m.recoveryHealth(); configured {
		state := 0
		if readable {
			state = 1
		}
		fmt.Fprintf(body, "# HELP cratectl_recovery_health_readable Whether this scrape read storage integrity and unfinished recovery.\n# TYPE cratectl_recovery_health_readable gauge\ncratectl_recovery_health_readable %d\n", state)
		if readable {
			writeSeries(body, recoverySeries(h))
		}
	}
	_, _ = io.WriteString(w, body.String())
}
