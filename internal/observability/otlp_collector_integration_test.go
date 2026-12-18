//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"bufio"
	"bytes"
	"context"
	"ctlplne.dev/cratectl/internal/spans"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// collectorImage is the stock OpenTelemetry Collector (contrib), pinned.
const collectorImage = "otel/opentelemetry-collector-contrib:0.167.0@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0"

// cratectl's OTLP JSON export is ingested by the stock OpenTelemetry
// Collector through its otlpjsonfile receiver, which reads the same encoding
// as OTLP/HTTP, and re-exported by its file exporter with the series, labels
// and values cratectl counted. No network port is opened.
func TestOTLPExportIsReadByTheStockCollector(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run the stock OpenTelemetry Collector; integration never silently skips", err)
	}
	registry := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/npm/") {
			_, _ = w.Write([]byte("package bytes"))
			return
		}
		http.NotFound(w, r)
	})
	metrics, err := NewCollector(registry, func() (int, int, uint64) { return 1, 16, 3 })
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/npm/a", "/npm/b", "/missing"} {
		metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	// /metrics has no scrape endpoint without a token; it reaches the registry
	// and counts as another client error.
	if w := httptest.NewRecorder(); func() int { metrics.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil)); return w.Code }() != 404 {
		t.Fatal("a collector without a token served /metrics")
	}
	root := t.TempDir()
	in, out := filepath.Join(root, "in"), filepath.Join(root, "out")
	for _, dir := range []string{in, out} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The collector runs as an unprivileged user inside its container.
	if err := os.Chmod(out, 0o777); err != nil {
		t.Fatal(err)
	}
	exporter := &OTLPExporter{Metrics: metrics, File: filepath.Join(in, "cratectl.jsonl"), Interval: time.Second, Instance: "otlp-test"}
	if err := exporter.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := exporter.Export(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exporter.File, 0o644); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(config, []byte(`receivers:
  otlpjsonfile:
    include: ["/in/*.jsonl"]
    start_at: beginning
exporters:
  file:
    path: /out/received.jsonl
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [otlpjsonfile]
      exporters: [file]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	name := "cratectl-otel-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	run := exec.Command(docker, "run", "--detach", "--name", name, "--network", "none",
		"--volume", in+":/in:ro", "--volume", out+":/out", "--volume", config+":/etc/cratectl-otel.yaml:ro", collectorImage, "--config", "/etc/cratectl-otel.yaml")
	if output, err := run.CombinedOutput(); err != nil {
		t.Fatal("start the collector", err, string(output))
	}
	defer func() { _ = exec.Command(docker, "rm", "--force", name).Run() }()
	received := filepath.Join(out, "received.jsonl")
	var data []byte
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if data, err = os.ReadFile(received); err == nil && bytes.Contains(data, []byte("cratectl.transfer.rejected")) {
			break
		}
	}
	if !bytes.Contains(data, []byte("cratectl.transfer.rejected")) {
		logs, _ := exec.Command(docker, "logs", name).CombinedOutput()
		t.Fatal("the collector did not re-export cratectl metrics", string(logs))
	}
	values := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
	for scanner.Scan() {
		var request struct {
			ResourceMetrics []struct {
				Resource struct {
					Attributes []otlpAttribute `json:"attributes"`
				} `json:"resource"`
				ScopeMetrics []struct {
					Metrics []struct {
						Name string `json:"name"`
						Sum  *struct {
							DataPoints []struct {
								Attributes []otlpAttribute `json:"attributes"`
								AsInt      string          `json:"asInt"`
							} `json:"dataPoints"`
							IsMonotonic bool `json:"isMonotonic"`
						} `json:"sum"`
						Histogram *struct {
							DataPoints []struct {
								Attributes []otlpAttribute `json:"attributes"`
								Count      string          `json:"count"`
							} `json:"dataPoints"`
						} `json:"histogram"`
						Gauge *struct {
							DataPoints []struct {
								AsInt string `json:"asInt"`
							} `json:"dataPoints"`
						} `json:"gauge"`
					} `json:"metrics"`
				} `json:"scopeMetrics"`
			} `json:"resourceMetrics"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			t.Fatal("collector output", err)
		}
		for _, resource := range request.ResourceMetrics {
			for _, a := range resource.Resource.Attributes {
				values["resource "+a.Key] = a.Value.StringValue
			}
			for _, scope := range resource.ScopeMetrics {
				for _, m := range scope.Metrics {
					switch {
					case m.Sum != nil:
						for _, p := range m.Sum.DataPoints {
							key := m.Name
							for _, a := range p.Attributes {
								key += " " + a.Key + "=" + a.Value.StringValue
							}
							values[key] = p.AsInt
						}
					case m.Histogram != nil:
						for _, p := range m.Histogram.DataPoints {
							if len(p.Attributes) == 1 {
								values[m.Name+" "+p.Attributes[0].Value.StringValue] = p.Count
							}
						}
					case m.Gauge != nil && len(m.Gauge.DataPoints) == 1:
						values[m.Name] = m.Gauge.DataPoints[0].AsInt
					}
				}
			}
		}
	}
	for key, want := range map[string]string{
		"resource service.name":                                      "cratectld",
		"resource service.instance.id":                               "otlp-test",
		"cratectl.http.requests protocol=npm outcome=success":        "2",
		"cratectl.http.requests protocol=other outcome=client_error": "2",
		"cratectl.http.request.duration npm":                         "2",
		"cratectl.http.response.body.size protocol=npm":              "26",
		"cratectl.transfer.rejected":                                 "3",
		"cratectl.transfer.capacity":                                 "16",
	} {
		if values[key] != want {
			t.Fatal("collector value", key, values[key], "want", want)
		}
	}
}

// cratectl pushes OTLP/HTTP JSON metrics, traces and logs to the stock
// OpenTelemetry Collector's otlp receiver over a loopback port, as the
// --otlp-*-endpoint flags do, and the collector re-exports what it received
// through file exporters: the projection backlog gauges, a request span that
// joined its caller's W3C trace, and an authorization refusal's log record in
// that trace.
func TestOTLPExportPushesToTheStockCollector(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run the stock OpenTelemetry Collector; integration never silently skips", err)
	}
	registry := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "denied") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		// The request's database transaction, as the store records it.
		spans.Start(r.Context(), "db.transaction", spans.Internal)(nil)
		_, _ = w.Write([]byte("package bytes"))
	})
	metrics, err := NewCollector(registry, func() (int, int, uint64) { return 2, 16, 5 })
	if err != nil {
		t.Fatal(err)
	}
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	metrics.EnableLogs()
	const callerTrace, callerSpan = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	traced := httptest.NewRequest(http.MethodGet, "/npm/a", nil)
	traced.Header.Set("traceparent", "00-"+callerTrace+"-"+callerSpan+"-01")
	metrics.ServeHTTP(httptest.NewRecorder(), traced)
	refused := httptest.NewRequest(http.MethodGet, "/npm/denied", nil)
	refused.Header.Set("traceparent", "00-"+callerTrace+"-"+callerSpan+"-01")
	metrics.ServeHTTP(httptest.NewRecorder(), refused)
	metrics.SetProjectionBacklog(func(context.Context) (int64, float64, error) { return 3, 12.5, nil })
	root := t.TempDir()
	out := filepath.Join(root, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	// The collector runs as an unprivileged user inside its container.
	if err := os.Chmod(out, 0o777); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(config, []byte(`receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  file:
    path: /out/received.jsonl
  file/traces:
    path: /out/traces.jsonl
  file/logs:
    path: /out/logs.jsonl
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [file]
    traces:
      receivers: [otlp]
      exporters: [file/traces]
    logs:
      receivers: [otlp]
      exporters: [file/logs]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	name := "cratectl-otel-push-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	run := exec.Command(docker, "run", "--detach", "--name", name, "--publish", "127.0.0.1::4318",
		"--volume", out+":/out", "--volume", config+":/etc/cratectl-otel.yaml:ro", collectorImage, "--config", "/etc/cratectl-otel.yaml")
	if output, err := run.CombinedOutput(); err != nil {
		t.Fatal("start the collector", err, string(output))
	}
	defer func() { _ = exec.Command(docker, "rm", "--force", name).Run() }()
	mapped, err := exec.Command(docker, "port", name, "4318/tcp").Output()
	address := strings.TrimSpace(strings.SplitN(string(mapped), "\n", 2)[0])
	if err != nil || !strings.HasPrefix(address, "127.0.0.1:") {
		t.Fatal("the collector's loopback port", err, string(mapped))
	}
	exporter := &OTLPExporter{Metrics: metrics, Endpoint: "http://" + address + "/v1/metrics", TracesEndpoint: "http://" + address + "/v1/traces",
		LogsEndpoint: "http://" + address + "/v1/logs", Interval: time.Second, Instance: "otlp-push-test"}
	if err := exporter.Validate(); err != nil {
		t.Fatal(err)
	}
	// The collector takes a few seconds to open its receiver.
	pushed := false
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline) && !pushed; time.Sleep(time.Second) {
		pushed = exporter.Export(context.Background()) == nil
	}
	if !pushed {
		logs, _ := exec.Command(docker, "logs", name).CombinedOutput()
		t.Fatal("the collector never accepted an OTLP/HTTP push", exporter.Export(context.Background()), string(logs))
	}
	received := filepath.Join(out, "received.jsonl")
	var data []byte
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if data, err = os.ReadFile(received); err == nil && bytes.Contains(data, []byte("cratectl.projection.pending")) {
			break
		}
	}
	gauges := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
	for scanner.Scan() {
		var request struct {
			ResourceMetrics []struct {
				Resource struct {
					Attributes []otlpAttribute `json:"attributes"`
				} `json:"resource"`
				ScopeMetrics []struct {
					Metrics []struct {
						Name  string `json:"name"`
						Gauge *struct {
							DataPoints []struct {
								AsInt string `json:"asInt"`
							} `json:"dataPoints"`
						} `json:"gauge"`
					} `json:"metrics"`
				} `json:"scopeMetrics"`
			} `json:"resourceMetrics"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			t.Fatal("collector output", err)
		}
		for _, resource := range request.ResourceMetrics {
			for _, a := range resource.Resource.Attributes {
				gauges["resource "+a.Key] = a.Value.StringValue
			}
			for _, scope := range resource.ScopeMetrics {
				for _, m := range scope.Metrics {
					if m.Gauge != nil && len(m.Gauge.DataPoints) == 1 {
						gauges[m.Name] = m.Gauge.DataPoints[0].AsInt
					}
				}
			}
		}
	}
	for key, want := range map[string]string{
		"resource service.instance.id": "otlp-push-test",
		"cratectl.transfer.admitted":   "2",
		"cratectl.transfer.capacity":   "16",
		"cratectl.projection.pending":  "3",
		"cratectl.projection.lag":      "12",
	} {
		if gauges[key] != want {
			logs, _ := exec.Command(docker, "logs", name).CombinedOutput()
			t.Fatal("collector value", key, gauges[key], "want", want, string(logs))
		}
	}
	// The span reached the collector's traces pipeline in its caller's trace.
	tracesFile := filepath.Join(out, "traces.jsonl")
	var traces []byte
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if traces, err = os.ReadFile(tracesFile); err == nil && bytes.Contains(traces, []byte(callerSpan)) {
			break
		}
	}
	requests, children := map[string]bool{}, map[string]string{}
	scanner = bufio.NewScanner(bytes.NewReader(traces))
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
	for scanner.Scan() {
		var request struct {
			ResourceSpans []struct {
				ScopeSpans []struct {
					Spans []struct {
						TraceID      string `json:"traceId"`
						SpanID       string `json:"spanId"`
						ParentSpanID string `json:"parentSpanId"`
						Name         string `json:"name"`
						Kind         int    `json:"kind"`
					} `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			t.Fatal("collector traces output", err)
		}
		for _, resource := range request.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				for _, s := range scope.Spans {
					if s.TraceID == callerTrace && s.ParentSpanID == callerSpan && s.Name == "GET npm" && s.Kind == 2 {
						requests[s.SpanID] = true
					}
					if s.TraceID == callerTrace && s.Name == "db.transaction" && s.Kind == 1 {
						children[s.ParentSpanID] = s.SpanID
					}
				}
			}
		}
	}
	// The served request's span has the child; the refused one has none.
	parented := false
	for parent := range children {
		parented = parented || requests[parent]
	}
	if len(requests) != 2 || len(children) != 1 || !parented {
		logs, _ := exec.Command(docker, "logs", name).CombinedOutput()
		t.Fatal("the collector did not re-export the request span and its child", string(traces), string(logs))
	}
	// The refusal's log record reached the logs pipeline, in the same trace.
	logsFile := filepath.Join(out, "logs.jsonl")
	var records []byte
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if records, err = os.ReadFile(logsFile); err == nil && bytes.Contains(records, []byte("auth_denied")) {
			break
		}
	}
	logged := false
	scanner = bufio.NewScanner(bytes.NewReader(records))
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
	for scanner.Scan() {
		var request struct {
			ResourceLogs []struct {
				ScopeLogs []struct {
					LogRecords []struct {
						SeverityText string `json:"severityText"`
						TraceID      string `json:"traceId"`
						Body         struct {
							StringValue string `json:"stringValue"`
						} `json:"body"`
					} `json:"logRecords"`
				} `json:"scopeLogs"`
			} `json:"resourceLogs"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			t.Fatal("collector logs output", err)
		}
		for _, resource := range request.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, r := range scope.LogRecords {
					logged = logged || r.SeverityText == "WARN" && r.TraceID == callerTrace && r.Body.StringValue == "GET npm auth_denied (403)"
				}
			}
		}
	}
	if !logged || bytes.Contains(records, []byte("/npm/denied")) {
		logs, _ := exec.Command(docker, "logs", name).CombinedOutput()
		t.Fatal("the collector did not re-export the refusal's log record", string(records), string(logs))
	}
}
