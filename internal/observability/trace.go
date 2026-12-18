// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/crypto"
)

// Request tracing. With tracing enabled the request wrapper records one
// SERVER span per sampled request. Its name is the method and fixed protocol
// group ("GET npm"), never a path, tenant or repository, and its attributes
// are the method, status code, protocol group and outcome. A request carrying
// one valid W3C traceparent joins that trace and follows its sampling flag;
// others are sampled at the configured ratio. Spans wait in a bounded buffer
// for the next OTLP export; when it is full the oldest are dropped and
// counted.

// MaxBufferedSpans bounds the spans held between exports.
const MaxBufferedSpans = 4096

// MaxChildSpans bounds the child spans one request records: its database
// transactions, blob reads and writes, and upstream requests. Further ones
// are counted as dropped.
const MaxChildSpans = 64

var traceparentHeader = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

type span struct {
	trace, id, parent string
	method            string
	lane, outcome     int
	status            int
	start, end        time.Time
	// A child span has a fixed name and kind, and may have failed.
	name   string
	kind   int
	failed bool
}

// requestSpans records one traced request's child spans under its span.
type requestSpans struct {
	m             *Metrics
	trace, parent string
	mu            sync.Mutex
	count         int
}

func (r *requestSpans) Record(name string, kind int, start, end time.Time, failed bool) {
	r.mu.Lock()
	r.count++
	over := r.count > MaxChildSpans
	r.mu.Unlock()
	id, err := crypto.RandomHex(8)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	if r.m.trace == nil {
		return
	}
	if over || err != nil {
		r.m.trace.dropped++
		return
	}
	r.m.finishSpan(span{trace: r.trace, id: id, parent: r.parent, name: name, kind: kind, failed: failed, start: start, end: end})
}

type tracer struct {
	ratio   float64
	spans   []span
	dropped uint64
}

// EnableTracing records sampled request spans for OTLP export. ratio is the
// share of requests without a parent trace to record, from 0 to 1.
func (m *Metrics) EnableTracing(ratio float64) error {
	if math.IsNaN(ratio) || ratio < 0 || ratio > 1 {
		return errors.New("the trace sampling ratio must be between 0 and 1")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.trace = &tracer{ratio: ratio}
	return nil
}

// traced reports whether tracing is enabled.
func (m *Metrics) traced() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.trace != nil
}

// beginSpan decides whether to trace a request: one valid traceparent decides
// by its sampled flag and names the parent; otherwise the ratio decides. ok
// is false when the request is not traced.
func (m *Metrics) beginSpan(r *http.Request) (s span, ok bool) {
	m.mu.Lock()
	t := m.trace
	m.mu.Unlock()
	if t == nil {
		return span{}, false
	}
	sampled := false
	if values := r.Header.Values("Traceparent"); len(values) == 1 {
		if match := traceparentHeader.FindStringSubmatch(values[0]); match != nil && match[1] != "00000000000000000000000000000000" && match[2] != "0000000000000000" {
			flags, _ := strconv.ParseUint(match[3], 16, 8)
			s.trace, s.parent, sampled = match[1], match[2], flags&1 == 1
		}
	}
	if s.trace == "" {
		sampled = t.ratio >= 1 || t.ratio > 0 && rand.Float64() < t.ratio
		if sampled {
			var err error
			if s.trace, err = crypto.RandomHex(16); err != nil {
				return span{}, false
			}
		}
	}
	if !sampled {
		return span{}, false
	}
	var err error
	if s.id, err = crypto.RandomHex(8); err != nil {
		return span{}, false
	}
	s.method, s.start = r.Method, time.Now()
	return s, true
}

// finishSpan buffers a completed span; m.mu is held.
func (m *Metrics) finishSpan(s span) {
	t := m.trace
	if t == nil {
		return
	}
	if len(t.spans) == MaxBufferedSpans {
		copy(t.spans, t.spans[1:])
		t.spans = t.spans[:len(t.spans)-1]
		t.dropped++
	}
	t.spans = append(t.spans, s)
}

type spanValue struct {
	StringValue string `json:"stringValue,omitempty"`
	IntValue    string `json:"intValue,omitempty"`
}

type spanAttribute struct {
	Key   string    `json:"key"`
	Value spanValue `json:"value"`
}

type otlpSpan struct {
	TraceID           string          `json:"traceId"`
	SpanID            string          `json:"spanId"`
	ParentSpanID      string          `json:"parentSpanId,omitempty"`
	Name              string          `json:"name"`
	Kind              int             `json:"kind"`
	StartTimeUnixNano string          `json:"startTimeUnixNano"`
	EndTimeUnixNano   string          `json:"endTimeUnixNano"`
	Attributes        []spanAttribute `json:"attributes"`
	Status            struct {
		Code int `json:"code,omitempty"`
	} `json:"status"`
}

// OTLPTracesRequest drains the buffered spans into one OTLP/HTTP JSON traces
// request. count is zero, and the request nil, when none are buffered.
func (m *Metrics) OTLPTracesRequest(instance string) (request []byte, count int, err error) {
	m.mu.Lock()
	var spans []span
	if m.trace != nil {
		spans, m.trace.spans = m.trace.spans, nil
	}
	m.mu.Unlock()
	if len(spans) == 0 {
		return nil, 0, nil
	}
	out := make([]otlpSpan, 0, len(spans))
	for _, s := range spans {
		if s.name != "" {
			child := otlpSpan{TraceID: s.trace, SpanID: s.id, ParentSpanID: s.parent, Name: s.name, Kind: s.kind,
				StartTimeUnixNano: nanos(s.start), EndTimeUnixNano: nanos(s.end), Attributes: []spanAttribute{}}
			if s.failed {
				child.Status.Code = 2
			}
			out = append(out, child)
			continue
		}
		o := otlpSpan{TraceID: s.trace, SpanID: s.id, ParentSpanID: s.parent, Name: s.method + " " + protocols[s.lane], Kind: 2,
			StartTimeUnixNano: nanos(s.start), EndTimeUnixNano: nanos(s.end), Attributes: []spanAttribute{
				{Key: "http.request.method", Value: spanValue{StringValue: s.method}},
				{Key: "cratectl.protocol", Value: spanValue{StringValue: protocols[s.lane]}},
				{Key: "cratectl.outcome", Value: spanValue{StringValue: outcomes[s.outcome]}},
			}}
		if s.status != 0 {
			o.Attributes = append(o.Attributes, spanAttribute{Key: "http.response.status_code", Value: spanValue{IntValue: strconv.Itoa(s.status)}})
		}
		// A server error or an aborted request is an error span.
		if s.outcome == 4 || s.outcome == 5 {
			o.Status.Code = 2
		}
		out = append(out, o)
	}
	request, err = json.Marshal(map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": attributes("service.name", "cratectld", "service.instance.id", instance)},
		"scopeSpans": []any{map[string]any{"scope": map[string]string{"name": "ctlplne.dev/cratectl/observability"}, "spans": out}},
	}}})
	return request, len(out), err
}

// droppedSpans is the count of spans dropped from a full buffer.
func (m *Metrics) droppedSpans() (uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.trace == nil {
		return 0, false
	}
	return m.trace.dropped, true
}
