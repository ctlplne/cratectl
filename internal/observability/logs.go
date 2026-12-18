// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"encoding/json"
	"strconv"
	"time"
)

// Request event logs. With logs enabled the request wrapper records one log
// record for each request that was refused for authorization (WARN), failed
// with a server error or was aborted (ERROR). Like spans, a record names the
// method and fixed protocol group and carries the method, status code,
// protocol group and outcome, never a path, tenant, repository or package;
// a traced request's record carries its trace and span IDs. Records wait in a
// bounded buffer for the next OTLP export; when it is full the oldest are
// dropped and counted.

// MaxBufferedLogRecords bounds the log records held between exports.
const MaxBufferedLogRecords = 4096

type logRecord struct {
	at            time.Time
	method        string
	lane, outcome int
	status        int
	trace, span   string
}

type logBuffer struct {
	records []logRecord
	dropped uint64
}

// EnableLogs records refusal and failure events for OTLP export.
func (m *Metrics) EnableLogs() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = &logBuffer{}
}

func (m *Metrics) logged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logs != nil
}

// recordEvent buffers a refused, failed or aborted request; m.mu is held.
func (m *Metrics) recordEvent(r logRecord) {
	b := m.logs
	if b == nil || r.outcome != 2 && r.outcome != 4 && r.outcome != 5 {
		return
	}
	if len(b.records) == MaxBufferedLogRecords {
		copy(b.records, b.records[1:])
		b.records = b.records[:len(b.records)-1]
		b.dropped++
	}
	b.records = append(b.records, r)
}

func (m *Metrics) droppedLogRecords() (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.logs == nil {
		return 0, false
	}
	return m.logs.dropped, true
}

type otlpLogRecord struct {
	TimeUnixNano   string          `json:"timeUnixNano"`
	SeverityNumber int             `json:"severityNumber"`
	SeverityText   string          `json:"severityText"`
	Body           spanValue       `json:"body"`
	Attributes     []spanAttribute `json:"attributes"`
	TraceID        string          `json:"traceId,omitempty"`
	SpanID         string          `json:"spanId,omitempty"`
}

// OTLPLogsRequest drains the buffered records into one OTLP/HTTP JSON logs
// request. count is zero, and the request nil, when none are buffered.
func (m *Metrics) OTLPLogsRequest(instance string) (request []byte, count int, err error) {
	m.mu.Lock()
	var records []logRecord
	if m.logs != nil {
		records, m.logs.records = m.logs.records, nil
	}
	m.mu.Unlock()
	if len(records) == 0 {
		return nil, 0, nil
	}
	out := make([]otlpLogRecord, 0, len(records))
	for _, r := range records {
		// OTLP severity numbers: 13 is WARN, 17 is ERROR.
		severity, text := 17, "ERROR"
		if r.outcome == 2 {
			severity, text = 13, "WARN"
		}
		body := r.method + " " + protocols[r.lane] + " " + outcomes[r.outcome]
		if r.status != 0 {
			body += " (" + strconv.Itoa(r.status) + ")"
		}
		record := otlpLogRecord{TimeUnixNano: nanos(r.at), SeverityNumber: severity, SeverityText: text, Body: spanValue{StringValue: body},
			TraceID: r.trace, SpanID: r.span, Attributes: []spanAttribute{
				{Key: "http.request.method", Value: spanValue{StringValue: r.method}},
				{Key: "cratectl.protocol", Value: spanValue{StringValue: protocols[r.lane]}},
				{Key: "cratectl.outcome", Value: spanValue{StringValue: outcomes[r.outcome]}},
			}}
		if r.status != 0 {
			record.Attributes = append(record.Attributes, spanAttribute{Key: "http.response.status_code", Value: spanValue{IntValue: strconv.Itoa(r.status)}})
		}
		out = append(out, record)
	}
	request, err = json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": attributes("service.name", "cratectld", "service.instance.id", instance)},
		"scopeLogs": []any{map[string]any{"scope": map[string]string{"name": "ctlplne.dev/cratectl/observability"}, "logRecords": out}},
	}}})
	return request, len(out), err
}
