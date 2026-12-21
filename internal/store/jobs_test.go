// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"fmt"
	"strings"
	"testing"
)

func TestReclamationFailureCodesAreScopedToTheirHandlers(t *testing.T) {
	cas := Job{Queue: "integrity", Kind: "storage.cas_reclaim"}
	staging := Job{Queue: "integrity", Kind: "storage.staging_reclaim"}
	for _, tc := range []struct {
		code         string
		cas, staging bool
	}{
		{"reclaim_attempt_unconfirmed", true, true},
		{"reclaim_requester_authorization", true, true},
		{"reclaim_cancelled", true, true},
		{"reclaim_storage_busy", true, false},
		{"reclaim_legacy_repairs", false, true},
		{"reclaim_unknown", false, false},
	} {
		if validJobFailure(cas, tc.code) != tc.cas || validJobFailure(staging, tc.code) != tc.staging {
			t.Errorf("incorrect handling of %q", tc.code)
		}
		for _, other := range []Job{{Queue: "integrity", Kind: "storage.inventory"}, {Queue: "maintenance", Kind: cas.Kind}, {Queue: "events", Kind: staging.Kind}} {
			if validJobFailure(other, tc.code) {
				t.Errorf("%s/%s accepted %q", other.Queue, other.Kind, tc.code)
			}
		}
	}
}

func FuzzJobID(f *testing.F) {
	f.Add("1:event")
	f.Add("23:integrity-" + strings.Repeat("a", 64))
	f.Add("42:reconcile-" + strings.Repeat("b", 64))
	f.Add("90:sweep-" + strings.Repeat("c", 64))
	f.Add("91:inventory-" + strings.Repeat("d", 64))
	f.Add("01:event")
	f.Add("-1:event")
	f.Add("1:unknown")
	f.Fuzz(func(t *testing.T, raw string) {
		n, task, e := ParseJobID(raw)
		if e == nil && (len(raw) > 96 || n < 1 || fmt.Sprintf("%d:%s", n, task) != raw) {
			t.Fatal("accepted an ambiguous job selector")
		}
	})
}
