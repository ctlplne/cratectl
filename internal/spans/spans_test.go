// SPDX-License-Identifier: BUSL-1.1
package spans

import (
	"context"
	"errors"
	"testing"
	"time"
)

type recorded struct {
	name   string
	kind   int
	failed bool
}

type recorder []recorded

func (r *recorder) Record(name string, kind int, start, end time.Time, failed bool) {
	if end.Before(start) {
		panic("span ended before it started")
	}
	*r = append(*r, recorded{name, kind, failed})
}

func TestStartRecordsOnlyInATracedContext(t *testing.T) {
	Start(context.Background(), "db.transaction", Internal)(errors.New("ignored"))
	var r recorder
	ctx := With(context.Background(), &r)
	Start(ctx, "db.transaction", Internal)(nil)
	Start(ctx, "upstream.request", Client)(errors.New("refused"))
	if len(r) != 2 || r[0] != (recorded{"db.transaction", Internal, false}) || r[1] != (recorded{"upstream.request", Client, true}) {
		t.Fatal(r)
	}
}
