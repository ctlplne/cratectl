// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestOTLPExportPostsJSONToTheCollector(t *testing.T) {
	metrics, err := NewCollector(http.NotFoundHandler(), func() (int, int, uint64) { return 0, 8, 0 })
	if err != nil {
		t.Fatal(err)
	}
	metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/npm/x", nil))
	status := http.StatusOK
	var got map[string]any
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/metrics" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Collector-Token") != "secret" || json.Unmarshal(body, &got) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(status)
	}))
	defer collector.Close()
	exporter := &OTLPExporter{Metrics: metrics, Endpoint: collector.URL + "/v1/metrics", Headers: http.Header{"X-Collector-Token": {"secret"}}, Interval: time.Second, Instance: "unit"}
	if err := exporter.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := exporter.Export(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["resourceMetrics"]; !ok {
		t.Fatal("collector did not receive resourceMetrics", got)
	}
	status = http.StatusServiceUnavailable
	if err := exporter.Export(context.Background()); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatal("a refused export was not reported", err)
	}
	for name, bad := range map[string]*OTLPExporter{
		"no target":    {Metrics: metrics, Interval: time.Second, Instance: "x"},
		"credentials":  {Metrics: metrics, Endpoint: "https://user:pass@collector.example/v1/metrics", Interval: time.Second, Instance: "x"},
		"fast":         {Metrics: metrics, Endpoint: collector.URL, Interval: time.Millisecond, Instance: "x"},
		"no instance":  {Metrics: metrics, Endpoint: collector.URL, Interval: time.Second},
		"other scheme": {Metrics: metrics, Endpoint: "ftp://collector.example/v1/metrics", Interval: time.Second, Instance: "x"},
	} {
		if bad.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}
