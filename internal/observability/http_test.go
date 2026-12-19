// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const fixtureToken = "cratectl-owned-metrics-fixture-32"

func TestMetricsUsesDedicatedTLSCredentialAndFixedSeries(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "stored")
			return
		}
		http.Error(w, "owned response private content", 403)
	})
	metrics, err := NewHTTP(next, []byte(fixtureToken+"\n"), func() (int, int, uint64) { return 1, 16, 3 })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(metrics)
	defer server.Close()
	perform := func(method, path, payload string, auth ...string) (int, http.Header, string) {
		t.Helper()
		request, err := http.NewRequest(method, server.URL+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range auth {
			request.Header.Add("Authorization", value)
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, response.Header, string(data)
	}
	for _, auth := range [][]string{nil, {"Bearer owned-unrelated-registry-token"}, {"Bearer " + fixtureToken, "Bearer duplicate"}} {
		code, _, body := perform("GET", "/metrics", "", auth...)
		if code != 401 || strings.Contains(body, "cratectl_http_") {
			t.Fatal("unauthorized scrape received process metrics")
		}
	}
	if code, _, _ := perform("POST", "/metrics", "", "Bearer "+fixtureToken); code != 405 {
		t.Fatal("scrape method constraint failed", code)
	}
	if code, _, _ := perform("GET", "/metrics?owned=ignored", "", "Bearer "+fixtureToken); code != 400 {
		t.Fatal("scrape query constraint failed", code)
	}
	if code, _, body := perform("PUT", "/r/owned-repo/owned-path?q=owned-query", "contents"); code != 201 || body != "stored" {
		t.Fatalf("wrapped upload changed the result %d %q", code, body)
	}
	if code, _, _ := perform("GET", "/r/owned-repo/owned-path", "", "Bearer owned-identity"); code != 403 {
		t.Fatal("wrapped denial changed the original status")
	}
	code, headers, text := perform("GET", "/metrics", "", "bEaReR "+fixtureToken)
	if code != 200 || headers.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || !strings.HasSuffix(text, "\n") {
		t.Fatal("invalid scrape status or content type")
	}
	for _, expected := range []string{
		`cratectl_http_requests_total{protocol="files",outcome="success"} 1`,
		`cratectl_http_requests_total{protocol="files",outcome="auth_denied"} 1`,
		`cratectl_http_request_duration_seconds_count{protocol="files"} 2`,
		`cratectl_http_request_duration_seconds_bucket{protocol="files",le="+Inf"} 2`,
		`cratectl_http_request_body_bytes_total{protocol="files"} 8`,
		"cratectl_transfer_admitted 1", "cratectl_transfer_capacity 16", "cratectl_transfer_rejected_total 3",
	} {
		if !strings.Contains(text, expected+"\n") {
			t.Errorf("missing exact metric %s", expected)
		}
	}
	for _, private := range []string{fixtureToken, "owned-repo", "owned-path", "owned-query", "owned-identity", "private content"} {
		if strings.Contains(text, private) {
			t.Fatalf("scrape included request-specific data %q", private)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Bearer "+fixtureToken)
	metrics.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("plaintext scrape returned HTTP %d", w.Code)
	}
}

func TestObservedWriterPreservesResponseControllerAndPanic(t *testing.T) {
	metrics, err := NewHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go/abort" {
			panic("owned handler stopped")
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, "ok")
	}), []byte(fixtureToken), func() (int, int, uint64) { return 0, 1, 0 })
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	metrics.ServeHTTP(w, httptest.NewRequest("GET", "/go/valid", nil))
	if !w.Flushed || w.Body.String() != "ok" {
		t.Fatal("instrumentation changed response controller or body")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("instrumentation swallowed the handler failure")
			}
		}()
		metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/go/abort", nil))
	}()
	got := metrics.protocols[protocol("/go/valid")]
	if got.count != 2 || got.active != 0 || got.requests[outcome(200, true)] != 1 || got.requests[outcome(0, false)] != 1 {
		t.Fatalf("unexpected request observations %+v", got)
	}
}

func TestMetricsExportProjectionBacklog(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	metrics, err := NewHTTP(next, []byte(fixtureToken), func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(metrics)
	defer server.Close()
	scrape := func() string {
		t.Helper()
		request, _ := http.NewRequest("GET", server.URL+"/metrics", nil)
		request.Header.Set("Authorization", "Bearer "+fixtureToken)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		return string(data)
	}
	if text := scrape(); strings.Contains(text, "cratectl_projection_") {
		t.Fatal("projection series without a reader", text)
	}
	failing := false
	metrics.SetProjectionBacklog(func(context.Context) (int64, float64, error) {
		if failing {
			return 0, 0, errors.New("database unavailable")
		}
		return 42, 7.5, nil
	})
	text := scrape()
	for _, expected := range []string{"cratectl_projection_backlog_readable 1", "cratectl_projection_pending_events 42", "cratectl_projection_lag_seconds 7.5"} {
		if !strings.Contains(text, expected+"\n") {
			t.Errorf("missing %s in %s", expected, text)
		}
	}
	request, err := metrics.OTLPRequest(time.Now(), "test:1")
	if err != nil || !strings.Contains(string(request), `"cratectl.projection.pending"`) || !strings.Contains(string(request), `"asInt":"42"`) ||
		!strings.Contains(string(request), `"cratectl.projection.lag"`) {
		t.Fatal("OTLP projection gauges", err, string(request))
	}
	failing = true
	text = scrape()
	if !strings.Contains(text, "cratectl_projection_backlog_readable 0\n") || strings.Contains(text, "cratectl_projection_pending_events") {
		t.Fatal("an unreadable backlog was reported as values", text)
	}
}

func TestMetricsExportOperationsHealth(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	metrics, err := NewHTTP(next, []byte(fixtureToken), func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(metrics)
	defer server.Close()
	scrape := func() string {
		t.Helper()
		request, _ := http.NewRequest("GET", server.URL+"/metrics", nil)
		request.Header.Set("Authorization", "Bearer "+fixtureToken)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(response.Body)
		return string(data)
	}
	if text := scrape(); strings.Contains(text, "cratectl_operations_health_readable") || strings.Contains(text, "cratectl_jobs_waiting") {
		t.Fatal("health series without a reader", text)
	}
	failing := false
	metrics.SetOperationsHealth(func(context.Context) (OperationsHealth, error) {
		if failing {
			return OperationsHealth{}, errors.New("database unavailable")
		}
		return OperationsHealth{Replicas: 3, ReplicasFailing: 1, ReplicasWithoutPass: 1, ReplicationLagSeconds: 90.5, ReplicationConflicts: 2, Feeds: 2, FeedsStale: 1,
			FeedAgeSeconds: 86401, ScansUnassessed: 7, Queues: map[string]int64{"events": 4, "replication": 1, "future-queue": 5}}, nil
	})
	text := scrape()
	for _, expected := range []string{"cratectl_operations_health_readable 1", "cratectl_replication_replicas 3", "cratectl_replication_failing 1",
		"cratectl_replication_without_complete_pass 1", "cratectl_replication_lag_seconds 90.5", "cratectl_replication_conflicts_open 2", "cratectl_intelligence_feeds 2",
		"cratectl_intelligence_feeds_stale 1", "cratectl_intelligence_snapshot_age_seconds 86401", "cratectl_scans_unassessed 7",
		`cratectl_jobs_waiting{queue="events"} 4`, `cratectl_jobs_waiting{queue="replication"} 1`, `cratectl_jobs_waiting{queue="integrity"} 0`, `cratectl_jobs_waiting{queue="other"} 5`} {
		if !strings.Contains(text, expected+"\n") {
			t.Errorf("missing %s in %s", expected, text)
		}
	}
	if strings.Contains(text, "future-queue") {
		t.Fatal("an unknown queue named a label", text)
	}
	request, err := metrics.OTLPRequest(time.Now(), "test:1")
	if err != nil || !strings.Contains(string(request), `"cratectl.replication.lag"`) || !strings.Contains(string(request), `"cratectl.intelligence.feeds.stale"`) ||
		!strings.Contains(string(request), `"cratectl.jobs.waiting"`) || !strings.Contains(string(request), `"asInt":"86401"`) {
		t.Fatal("OTLP health gauges", err, string(request))
	}
	failing = true
	text = scrape()
	if !strings.Contains(text, "cratectl_operations_health_readable 0\n") || strings.Contains(text, "cratectl_replication_replicas") || strings.Contains(text, "cratectl_jobs_waiting") {
		t.Fatal("an unreadable health was reported as values", text)
	}
}

// The Go runtime's memory and goroutine gauges appear on every scrape and in
// OTLP exports, with values the running test process makes plausible: some
// live heap, a runtime total at least that large, and live goroutines.
func TestMetricsExportRuntimeMemory(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	metrics, err := NewHTTP(next, []byte(fixtureToken), func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(metrics)
	defer server.Close()
	request, _ := http.NewRequest("GET", server.URL+"/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+fixtureToken)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	values := map[string]float64{}
	for _, line := range strings.Split(string(data), "\n") {
		name, raw, ok := strings.Cut(line, " ")
		if ok && strings.HasPrefix(name, "cratectl_go_") {
			value, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				t.Fatal("unparsable runtime gauge", line)
			}
			values[name] = value
		}
	}
	if len(values) != 5 || values["cratectl_go_heap_objects_bytes"] <= 0 || values["cratectl_go_memory_bytes"] < values["cratectl_go_heap_objects_bytes"] ||
		values["cratectl_go_goroutines"] < 1 || !strings.Contains(string(data), "# TYPE cratectl_go_heap_released_bytes gauge") {
		t.Fatal("runtime gauges", values)
	}
	export, err := metrics.OTLPRequest(time.Now(), "test-instance")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{`"cratectl.go.heap.objects"`, `"cratectl.go.heap.free"`, `"cratectl.go.heap.released"`, `"cratectl.go.memory"`, `"cratectl.go.goroutines"`} {
		if !strings.Contains(string(export), name) {
			t.Fatal("OTLP export lacks", name)
		}
	}
}

// readFromRecorder is a response writer with its own io.ReaderFrom, as
// net/http's is: it records how much of the body arrived through it.
type readFromRecorder struct {
	*httptest.ResponseRecorder
	readFrom int64
	file     bool
}

func (w *readFromRecorder) ReadFrom(src io.Reader) (int64, error) {
	if limited, ok := src.(*io.LimitedReader); ok {
		_, w.file = limited.R.(*os.File)
	} else {
		_, w.file = src.(*os.File)
	}
	n, err := io.Copy(struct{ io.Writer }{w.ResponseRecorder}, src)
	w.readFrom += n
	return n, err
}

// A stored file served through the instrumented writer still reaches the
// underlying writer's io.ReaderFrom, which is where net/http uses sendfile,
// and its status and bytes are still counted.
func TestObservedWriterKeepsTheFileCopyPath(t *testing.T) {
	content := bytes.Repeat([]byte("cratectl"), 64<<10)
	file, err := os.CreateTemp(t.TempDir(), "body")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.Write(content); err != nil {
		t.Fatal(err)
	}
	metrics, err := NewHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "body.bin", time.Unix(0, 0), file)
	}), []byte(fixtureToken), func() (int, int, uint64) { return 0, 1, 0 })
	if err != nil {
		t.Fatal(err)
	}
	w := &readFromRecorder{ResponseRecorder: httptest.NewRecorder()}
	metrics.ServeHTTP(w, httptest.NewRequest("GET", "/files/fixtures/body.bin", nil))
	if w.Code != 200 || w.readFrom != int64(len(content)) || !w.file || !bytes.Equal(w.Body.Bytes(), content) {
		t.Fatalf("status %d, %d of %d bytes through ReadFrom (file %v)", w.Code, w.readFrom, len(content), w.file)
	}
	got := metrics.protocols[protocol("/files/fixtures/body.bin")]
	if got.sent != uint64(len(content)) || got.requests[outcome(200, true)] != 1 {
		t.Fatalf("unexpected observations %+v", got)
	}
}
