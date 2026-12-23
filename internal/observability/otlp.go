// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// OTLP exports the same fixed series as /metrics in the OpenTelemetry
// protocol's JSON encoding (OTLP/HTTP), with no vendor backend: to a
// collector endpoint, to an append-only JSON lines file, or both.

type otlpValue struct {
	StringValue string `json:"stringValue"`
}

type otlpAttribute struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

func attributes(pairs ...string) []otlpAttribute {
	out := make([]otlpAttribute, 0, len(pairs)/2)
	for n := 0; n+1 < len(pairs); n += 2 {
		out = append(out, otlpAttribute{Key: pairs[n], Value: otlpValue{StringValue: pairs[n+1]}})
	}
	return out
}

type otlpNumber struct {
	Attributes        []otlpAttribute `json:"attributes,omitempty"`
	StartTimeUnixNano string          `json:"startTimeUnixNano,omitempty"`
	TimeUnixNano      string          `json:"timeUnixNano"`
	AsInt             string          `json:"asInt"`
}

type otlpHistogramPoint struct {
	Attributes        []otlpAttribute `json:"attributes,omitempty"`
	StartTimeUnixNano string          `json:"startTimeUnixNano"`
	TimeUnixNano      string          `json:"timeUnixNano"`
	Count             string          `json:"count"`
	Sum               float64         `json:"sum"`
	BucketCounts      []string        `json:"bucketCounts"`
	ExplicitBounds    []float64       `json:"explicitBounds"`
}

type otlpMetric struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Unit        string `json:"unit"`
	Sum         *struct {
		DataPoints             []otlpNumber `json:"dataPoints"`
		AggregationTemporality int          `json:"aggregationTemporality"`
		IsMonotonic            bool         `json:"isMonotonic"`
	} `json:"sum,omitempty"`
	Gauge *struct {
		DataPoints []otlpNumber `json:"dataPoints"`
	} `json:"gauge,omitempty"`
	Histogram *struct {
		DataPoints             []otlpHistogramPoint `json:"dataPoints"`
		AggregationTemporality int                  `json:"aggregationTemporality"`
	} `json:"histogram,omitempty"`
}

// cumulative is OTLP's AGGREGATION_TEMPORALITY_CUMULATIVE.
const cumulative = 2

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

// OTLPRequest encodes one ExportMetricsServiceRequest for the current
// counters. Instance identifies this process in service.instance.id.
func (m *Metrics) OTLPRequest(now time.Time, instance string) ([]byte, error) {
	m.mu.Lock()
	snapshot := m.protocols
	m.mu.Unlock()
	start, at := nanos(m.started), nanos(now)
	sum := func(name, description, unit string, points []otlpNumber) otlpMetric {
		metric := otlpMetric{Name: name, Description: description, Unit: unit}
		metric.Sum = &struct {
			DataPoints             []otlpNumber `json:"dataPoints"`
			AggregationTemporality int          `json:"aggregationTemporality"`
			IsMonotonic            bool         `json:"isMonotonic"`
		}{points, cumulative, true}
		return metric
	}
	gauge := func(name, description, unit string, points []otlpNumber) otlpMetric {
		metric := otlpMetric{Name: name, Description: description, Unit: unit}
		metric.Gauge = &struct {
			DataPoints []otlpNumber `json:"dataPoints"`
		}{points}
		return metric
	}
	var requests, received, sent, active []otlpNumber
	var durations []otlpHistogramPoint
	bounds := make([]float64, len(upperBounds))
	for n, ceiling := range upperBounds {
		bounds[n] = ceiling.Seconds()
	}
	for i, name := range protocols {
		for j, status := range outcomes {
			requests = append(requests, otlpNumber{Attributes: attributes("protocol", name, "outcome", status), StartTimeUnixNano: start, TimeUnixNano: at,
				AsInt: strconv.FormatUint(snapshot[i].requests[j], 10)})
		}
		received = append(received, otlpNumber{Attributes: attributes("protocol", name), StartTimeUnixNano: start, TimeUnixNano: at, AsInt: strconv.FormatUint(snapshot[i].received, 10)})
		sent = append(sent, otlpNumber{Attributes: attributes("protocol", name), StartTimeUnixNano: start, TimeUnixNano: at, AsInt: strconv.FormatUint(snapshot[i].sent, 10)})
		active = append(active, otlpNumber{Attributes: attributes("protocol", name), TimeUnixNano: at, AsInt: strconv.FormatUint(snapshot[i].active, 10)})
		// OTLP buckets are per-bucket counts with one more bucket than bounds.
		counts := make([]string, 0, len(upperBounds)+1)
		var below uint64
		for _, c := range snapshot[i].buckets {
			counts = append(counts, strconv.FormatUint(c, 10))
			below += c
		}
		counts = append(counts, strconv.FormatUint(snapshot[i].count-below, 10))
		durations = append(durations, otlpHistogramPoint{Attributes: attributes("protocol", name), StartTimeUnixNano: start, TimeUnixNano: at,
			Count: strconv.FormatUint(snapshot[i].count, 10), Sum: snapshot[i].seconds, BucketCounts: counts, ExplicitBounds: bounds})
	}
	inUse, capacity, rejected := m.admission()
	histogram := otlpMetric{Name: "cratectl.http.request.duration", Description: "Time spent handling a request.", Unit: "s"}
	histogram.Histogram = &struct {
		DataPoints             []otlpHistogramPoint `json:"dataPoints"`
		AggregationTemporality int                  `json:"aggregationTemporality"`
	}{durations, cumulative}
	metrics := []otlpMetric{
		sum("cratectl.http.requests", "Completed or aborted HTTP requests by fixed protocol and outcome.", "{request}", requests),
		histogram,
		sum("cratectl.http.request.body.size", "Bytes read by application request handlers.", "By", received),
		sum("cratectl.http.response.body.size", "Body bytes written by HTTP handlers.", "By", sent),
		gauge("cratectl.http.requests.in_flight", "Current application request handlers.", "{request}", active),
		gauge("cratectl.transfer.admitted", "Current admitted registry requests.", "{request}", []otlpNumber{{TimeUnixNano: at, AsInt: strconv.Itoa(inUse)}}),
		gauge("cratectl.transfer.capacity", "Configured registry admission slots.", "{request}", []otlpNumber{{TimeUnixNano: at, AsInt: strconv.Itoa(capacity)}}),
		sum("cratectl.transfer.rejected", "Registry requests refused because no admission slot was free for their tenant.", "{request}", []otlpNumber{{StartTimeUnixNano: start, TimeUnixNano: at, AsInt: strconv.FormatUint(rejected, 10)}}),
	}
	for _, g := range runtimeGauges() {
		metrics = append(metrics, gauge("cratectl."+strings.ReplaceAll(strings.TrimSuffix(g.name, "_bytes"), "_", "."), g.help, g.unit,
			[]otlpNumber{{TimeUnixNano: at, AsInt: strconv.FormatInt(int64(g.value), 10)}}))
	}
	if pending, lag, configured, readable := m.projectionBacklog(); configured && readable {
		metrics = append(metrics,
			gauge("cratectl.projection.pending", "Event projection jobs not yet applied, across tenants.", "{event}",
				[]otlpNumber{{TimeUnixNano: at, AsInt: strconv.FormatInt(pending, 10)}}),
			gauge("cratectl.projection.lag", "Age in whole seconds of the oldest event awaiting projection; 0 when projections are current.", "s",
				[]otlpNumber{{TimeUnixNano: at, AsInt: strconv.FormatInt(int64(lag), 10)}}))
	}
	if h, configured, readable := m.operationsHealth(); configured && readable {
		for _, g := range healthGauges(h) {
			unit := "1"
			if strings.HasSuffix(g.name, "_seconds") {
				unit = "s"
			}
			metrics = append(metrics, gauge("cratectl."+strings.ReplaceAll(strings.TrimSuffix(g.name, "_seconds"), "_", "."), g.help, unit,
				[]otlpNumber{{TimeUnixNano: at, AsInt: strconv.FormatInt(int64(g.value), 10)}}))
		}
		var waiting []otlpNumber
		for _, queue := range healthQueues {
			waiting = append(waiting, otlpNumber{Attributes: attributes("queue", queue), TimeUnixNano: at, AsInt: strconv.FormatInt(h.Queues[queue], 10)})
		}
		metrics = append(metrics, gauge("cratectl.jobs.waiting", "Jobs waiting to run, by queue, across tenants.", "{job}", waiting))
	}
	series := m.activitySeries()
	if h, configured, readable := m.recoveryHealth(); configured && readable {
		series = append(series, recoverySeries(h)...)
	}
	for _, one := range series {
		points := make([]otlpNumber, len(one.points))
		for n, p := range one.points {
			points[n] = otlpNumber{TimeUnixNano: at, AsInt: strconv.FormatUint(p.value, 10)}
			if one.label != "" {
				points[n].Attributes = attributes(one.label, p.label)
			}
			if one.counter {
				points[n].StartTimeUnixNano = start
			}
		}
		name := "cratectl." + strings.ReplaceAll(strings.TrimSuffix(one.name, "_total"), "_", ".")
		if one.counter {
			metrics = append(metrics, sum(name, one.help, one.unit, points))
		} else {
			metrics = append(metrics, gauge(name, one.help, one.unit, points))
		}
	}
	request := map[string]any{"resourceMetrics": []any{map[string]any{
		"resource":     map[string]any{"attributes": attributes("service.name", "cratectld", "service.instance.id", instance)},
		"scopeMetrics": []any{map[string]any{"scope": map[string]string{"name": "ctlplne.dev/cratectl/observability"}, "metrics": metrics}},
	}}}
	return json.Marshal(request)
}

// OTLPExporter periodically exports a Metrics registry.
type OTLPExporter struct {
	Metrics *Metrics
	// Endpoint is an OTLP/HTTP metrics URL, normally ending in /v1/metrics.
	Endpoint string
	// Headers are sent with each export, for example a collector token.
	Headers http.Header
	// File receives one JSON request per line, appended with 0600 mode.
	File string
	// TracesEndpoint and TracesFile receive the sampled request spans when
	// tracing is enabled, as OTLP/HTTP JSON traces requests.
	TracesEndpoint string
	TracesFile     string
	// LogsEndpoint and LogsFile receive request event log records when logs
	// are enabled, as OTLP/HTTP JSON logs requests.
	LogsEndpoint string
	LogsFile     string
	Interval     time.Duration
	Instance     string
	Client       *http.Client
}

// Validate checks an exporter's configuration.
func (e *OTLPExporter) Validate() error {
	if e.Metrics == nil || e.Endpoint == "" && e.File == "" && e.TracesEndpoint == "" && e.TracesFile == "" && e.LogsEndpoint == "" && e.LogsFile == "" || e.Interval < time.Second || e.Interval > time.Hour || e.Instance == "" || len(e.Instance) > 128 {
		return errors.New("OTLP export needs metrics, an endpoint or file, an interval of 1s to 1h and an instance name")
	}
	for _, endpoint := range []string{e.Endpoint, e.TracesEndpoint, e.LogsEndpoint} {
		if endpoint != "" {
			u, err := url.Parse(endpoint)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
				return errors.New("OTLP endpoint must be an http or https URL without credentials")
			}
		}
	}
	if (e.TracesEndpoint != "" || e.TracesFile != "") && !e.Metrics.traced() {
		return errors.New("OTLP trace export needs tracing enabled")
	}
	if (e.LogsEndpoint != "" || e.LogsFile != "") && !e.Metrics.logged() {
		return errors.New("OTLP log export needs logs enabled")
	}
	return nil
}

// Export sends one metrics request now, and the spans buffered since the
// last export when traces are exported.
func (e *OTLPExporter) Export(ctx context.Context) error {
	body, err := e.Metrics.OTLPRequest(time.Now(), e.Instance)
	if err != nil {
		return err
	}
	if err := e.deliver(ctx, e.File, e.Endpoint, body); err != nil {
		return err
	}
	if e.TracesFile != "" || e.TracesEndpoint != "" {
		traces, count, err := e.Metrics.OTLPTracesRequest(e.Instance)
		if err != nil {
			return err
		}
		if count > 0 {
			if err := e.deliver(ctx, e.TracesFile, e.TracesEndpoint, traces); err != nil {
				return err
			}
		}
	}
	if e.LogsFile != "" || e.LogsEndpoint != "" {
		logs, count, err := e.Metrics.OTLPLogsRequest(e.Instance)
		if err != nil || count == 0 {
			return err
		}
		return e.deliver(ctx, e.LogsFile, e.LogsEndpoint, logs)
	}
	return nil
}

// deliver appends one request to a JSON lines file and posts it to a
// collector endpoint, each when configured.
func (e *OTLPExporter) deliver(ctx context.Context, path, endpoint string, body []byte) error {
	if path != "" {
		file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = file.Write(append(body, '\n'))
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if endpoint == "" {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for key, values := range e.Headers {
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	request.Header.Set("Content-Type", "application/json")
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("OTLP collector answered %d", response.StatusCode)
	}
	return nil
}

// Run exports every interval until ctx ends, reporting failures to report.
func (e *OTLPExporter) Run(ctx context.Context, report func(error)) {
	ticker := time.NewTicker(e.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// One final export keeps the last counters.
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			if err := e.Export(final); err != nil && report != nil {
				report(err)
			}
			cancel()
			return
		case <-ticker.C:
			if err := e.Export(ctx); err != nil && report != nil {
				report(err)
			}
		}
	}
}
