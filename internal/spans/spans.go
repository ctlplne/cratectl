// SPDX-License-Identifier: BUSL-1.1

// Package spans lets the work a traced request causes record child spans
// without any telemetry dependency (ADR 0162). The request wrapper puts a
// Recorder in the request's context; Start is a no-op without one, so
// untraced requests and background work pay one context lookup.
package spans

import (
	"context"
	"time"
)

// Span kinds, as OTLP numbers them.
const (
	Internal = 1
	Client   = 3
)

// Recorder receives a traced request's finished child spans.
type Recorder interface {
	Record(name string, kind int, start, end time.Time, failed bool)
}

type key struct{}

// With returns ctx carrying r.
func With(ctx context.Context, r Recorder) context.Context {
	return context.WithValue(ctx, key{}, r)
}

// Start begins a child span when ctx belongs to a traced request. name is
// fixed text naming the operation, such as "db.transaction"; it never holds
// a path, tenant, repository or other request data. The returned function
// ends the span; a non-nil error marks it failed.
func Start(ctx context.Context, name string, kind int) func(error) {
	r, _ := ctx.Value(key{}).(Recorder)
	if r == nil {
		return func(error) {}
	}
	start := time.Now()
	return func(err error) { r.Record(name, kind, start, time.Now(), err != nil) }
}
