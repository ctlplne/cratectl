// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"ctlplne.dev/cratectl/internal/spans"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type tracedSpans struct {
	ResourceSpans []struct {
		ScopeSpans []struct {
			Spans []struct {
				TraceID      string `json:"traceId"`
				SpanID       string `json:"spanId"`
				ParentSpanID string `json:"parentSpanId"`
				Name         string `json:"name"`
				Kind         int    `json:"kind"`
				Attributes   []struct {
					Key   string `json:"key"`
					Value struct {
						StringValue string `json:"stringValue"`
						IntValue    string `json:"intValue"`
					} `json:"value"`
				} `json:"attributes"`
				Status struct {
					Code int `json:"code"`
				} `json:"status"`
			} `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func TestTracingRecordsSampledRequestSpansWithoutPaths(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "broken") {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	metrics, err := NewCollector(next, func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string, traceparent ...string) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		for _, v := range traceparent {
			r.Header.Add("traceparent", v)
		}
		metrics.ServeHTTP(httptest.NewRecorder(), r)
	}
	request("/npm/private-tenant-package")
	if body, count, err := metrics.OTLPTracesRequest("test"); body != nil || count != 0 || err != nil {
		t.Fatal("spans without tracing", count, err)
	}
	for _, ratio := range []float64{-0.1, 1.5, math.NaN()} {
		if metrics.EnableTracing(ratio) == nil {
			t.Fatal("accepted ratio", ratio)
		}
	}
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	const parentTrace, parentSpan = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	request("/npm/private-tenant-package")
	request("/r/private-repo/broken")
	request("/pypi/simple/x/", "00-"+parentTrace+"-"+parentSpan+"-01")
	// A parent that is not sampled is followed even at ratio 1.
	request("/pypi/simple/y/", "00-"+parentTrace+"-"+parentSpan+"-00")
	body, count, err := metrics.OTLPTracesRequest("test-instance")
	if err != nil || count != 3 {
		t.Fatal("traced spans", count, err)
	}
	for _, private := range []string{"private-tenant-package", "private-repo", "simple/x"} {
		if strings.Contains(string(body), private) {
			t.Fatal("a span carried a request path", private)
		}
	}
	var decoded tracedSpans
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	spans := decoded.ResourceSpans[0].ScopeSpans[0].Spans
	attribute := func(i int, key string) string {
		for _, a := range spans[i].Attributes {
			if a.Key == key {
				return a.Value.StringValue + a.Value.IntValue
			}
		}
		return ""
	}
	if spans[0].Name != "GET npm" || spans[0].Kind != 2 || len(spans[0].TraceID) != 32 || len(spans[0].SpanID) != 16 || spans[0].ParentSpanID != "" ||
		attribute(0, "http.response.status_code") != "200" || attribute(0, "cratectl.outcome") != "success" || spans[0].Status.Code != 0 {
		t.Fatalf("npm span %+v", spans[0])
	}
	if spans[1].Name != "GET files" || attribute(1, "http.response.status_code") != "500" || spans[1].Status.Code != 2 {
		t.Fatalf("server error span %+v", spans[1])
	}
	if spans[2].TraceID != parentTrace || spans[2].ParentSpanID != parentSpan || spans[2].SpanID == parentSpan {
		t.Fatalf("span did not join its parent trace %+v", spans[2])
	}
	if _, again, _ := metrics.OTLPTracesRequest("test-instance"); again != 0 {
		t.Fatal("exported spans were not drained", again)
	}
	// Malformed or repeated parents are ignored; ratio 0 then traces nothing.
	if err := metrics.EnableTracing(0); err != nil {
		t.Fatal(err)
	}
	request("/npm/a")
	request("/npm/b", "00-00000000000000000000000000000000-"+parentSpan+"-01")
	request("/npm/c", "01-"+parentTrace+"-"+parentSpan+"-01")
	request("/npm/d", "00-"+parentTrace+"-"+parentSpan+"-01", "00-"+parentTrace+"-"+parentSpan+"-01")
	if _, none, _ := metrics.OTLPTracesRequest("test-instance"); none != 0 {
		t.Fatal("unsampled requests were traced", none)
	}
}

func TestTracingBoundsItsBuffer(t *testing.T) {
	metrics, err := NewHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), []byte(fixtureToken), func() (int, int, uint64) { return 0, 1, 0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	for range MaxBufferedSpans + 5 {
		metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/npm/x", nil))
	}
	if dropped, tracing := metrics.droppedSpans(); !tracing || dropped != 5 {
		t.Fatal("dropped spans", dropped)
	}
	server := httptest.NewTLSServer(metrics)
	defer server.Close()
	request, _ := http.NewRequest("GET", server.URL+"/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+fixtureToken)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var text strings.Builder
	buffer := make([]byte, 1<<16)
	for {
		n, err := response.Body.Read(buffer)
		text.WriteString(string(buffer[:n]))
		if err != nil {
			break
		}
	}
	if !strings.Contains(text.String(), "cratectl_trace_spans_dropped_total 5\n") {
		t.Fatal("dropped span counter", text.String())
	}
	if _, count, _ := metrics.OTLPTracesRequest("x"); count != MaxBufferedSpans {
		t.Fatal("buffered spans", count)
	}
	exporter := &OTLPExporter{Metrics: metrics, TracesEndpoint: "http://collector.invalid/v1/traces", Interval: time.Second, Instance: "x"}
	if err := exporter.Validate(); err != nil {
		t.Fatal("trace-only export", err)
	}
	untraced, _ := NewCollector(http.NotFoundHandler(), func() (int, int, uint64) { return 0, 1, 0 })
	exporter = &OTLPExporter{Metrics: untraced, Endpoint: "http://collector.invalid/v1/metrics", TracesEndpoint: "http://collector.invalid/v1/traces", Interval: time.Second, Instance: "x"}
	if err := exporter.Validate(); err == nil {
		t.Fatal("trace export without tracing was accepted")
	}
}

func TestLogsRecordRefusalsAndFailuresWithoutPaths(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "denied"):
			w.WriteHeader(403)
		case strings.Contains(r.URL.Path, "broken"):
			w.WriteHeader(502)
		case strings.Contains(r.URL.Path, "missing"):
			w.WriteHeader(404)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
	metrics, err := NewCollector(next, func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	metrics.EnableLogs()
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/npm/private-ok", "/npm/private-missing", "/pypi/private-denied", "/r/private-broken"} {
		metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	body, count, err := metrics.OTLPLogsRequest("test")
	if err != nil || count != 2 || strings.Contains(string(body), "private") {
		t.Fatal("log records", count, err, string(body))
	}
	var decoded struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					SeverityNumber int    `json:"severityNumber"`
					SeverityText   string `json:"severityText"`
					TraceID        string `json:"traceId"`
					SpanID         string `json:"spanId"`
					Body           struct {
						StringValue string `json:"stringValue"`
					} `json:"body"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	records := decoded.ResourceLogs[0].ScopeLogs[0].LogRecords
	if records[0].SeverityText != "WARN" || records[0].SeverityNumber != 13 || records[0].Body.StringValue != "GET pypi auth_denied (403)" ||
		len(records[0].TraceID) != 32 || len(records[0].SpanID) != 16 {
		t.Fatalf("authorization refusal %+v", records[0])
	}
	if records[1].SeverityText != "ERROR" || records[1].SeverityNumber != 17 || records[1].Body.StringValue != "GET files server_error (502)" {
		t.Fatalf("server error %+v", records[1])
	}
	if _, again, _ := metrics.OTLPLogsRequest("test"); again != 0 {
		t.Fatal("exported records were not drained")
	}
	untraced, _ := NewCollector(next, func() (int, int, uint64) { return 0, 1, 0 })
	exporter := &OTLPExporter{Metrics: untraced, LogsEndpoint: "http://collector.invalid/v1/logs", Interval: time.Second, Instance: "x"}
	if exporter.Validate() == nil {
		t.Fatal("log export without logs enabled was accepted")
	}
	untraced.EnableLogs()
	if err := exporter.Validate(); err != nil {
		t.Fatal("log-only export", err)
	}
}

// A traced request's work records child spans of the request span: fixed
// names and kinds, a failed one as an error, none for untraced requests, and
// at most MaxChildSpans per request with the rest counted as dropped.
func TestTracingRecordsChildSpansOfTheRequest(t *testing.T) {
	children := 2
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spans.Start(r.Context(), "db.transaction", spans.Internal)(nil)
		spans.Start(r.Context(), "upstream.request", spans.Client)(errors.New("refused"))
		for n := 2; n < children; n++ {
			spans.Start(r.Context(), "blob.read", spans.Internal)(nil)
		}
		_, _ = w.Write([]byte("ok"))
	})
	metrics, err := NewCollector(next, func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/npm/untraced", nil))
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/npm/private-tenant-package", nil))
	body, count, err := metrics.OTLPTracesRequest("test")
	if err != nil || count != 3 {
		t.Fatal("spans", count, err)
	}
	var request struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []otlpSpan `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	got := request.ResourceSpans[0].ScopeSpans[0].Spans
	parent := got[2]
	if parent.Name != "GET npm" || parent.Kind != 2 || parent.ParentSpanID != "" {
		t.Fatal("request span last", parent)
	}
	for n, want := range []struct {
		name       string
		kind, code int
	}{{"db.transaction", 1, 0}, {"upstream.request", 3, 2}} {
		c := got[n]
		if c.Name != want.name || c.Kind != want.kind || c.Status.Code != want.code || c.TraceID != parent.TraceID || c.ParentSpanID != parent.SpanID || c.SpanID == parent.SpanID || len(c.Attributes) != 0 {
			t.Fatal("child span", n, c)
		}
	}
	if strings.Contains(string(body), "private-tenant-package") {
		t.Fatal("a child span exposed the request path")
	}
	children = MaxChildSpans + 3
	metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/npm/many", nil))
	if _, count, err := metrics.OTLPTracesRequest("test"); err != nil || count != MaxChildSpans+1 {
		t.Fatal("bounded child spans", count, err)
	}
	if dropped, ok := metrics.droppedSpans(); !ok || dropped != 3 {
		t.Fatal("dropped child spans", dropped, ok)
	}
}
