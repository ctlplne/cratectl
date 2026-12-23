// SPDX-License-Identifier: BUSL-1.1
package observability

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestActivityAndRecoverySeriesKeepFixedLabels(t *testing.T) {
	token := strings.Repeat("t", 40)
	metrics, err := NewHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reason := r.URL.Query().Get("withhold"); reason != "" {
			w.(interface{ PolicyWithheld(string) }).PolicyWithheld(reason)
		}
		w.WriteHeader(http.StatusForbidden)
	}), []byte(token), func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	scrape := func() string {
		t.Helper()
		r := httptest.NewRequest("GET", "https://registry.invalid/metrics", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		metrics.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for _, path := range []string{"/r/a?withhold=denied", "/r/a?withhold=denied", "/r/a?withhold=signature", "/r/a?withhold=secret-tenant", "/r/a"} {
		metrics.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	text := scrape()
	for _, want := range []string{`cratectl_policy_withheld_total{reason="denied"} 2`, `cratectl_policy_withheld_total{reason="signature"} 1`, `cratectl_policy_withheld_total{reason="release"} 0`} {
		if !strings.Contains(text, want+"\n") {
			t.Fatal("lacks", want, text)
		}
	}
	for _, unwanted := range []string{"secret-tenant", "cratectl_cache_answers_total", "cratectl_recovery_health_readable"} {
		if strings.Contains(text, unwanted) {
			t.Fatal("reports", unwanted, "before anything reads it")
		}
	}
	failing := true
	metrics.SetRegistryActivity(func() RegistryActivity {
		return RegistryActivity{Cache: map[string]uint64{"hit": 7, "secret-tenant": 9}, Tenants: 2, LargestShare: 12, ShareLimited: 3, FillsInUse: 1, FillCapacity: 4}
	})
	metrics.SetRecoveryHealth(func(context.Context) (RecoveryHealth, error) {
		if failing {
			return RecoveryHealth{}, errors.New("the database does not answer")
		}
		return RecoveryHealth{Damaged: map[string]int64{"missing": 1}, SchedulesOverdue: 2, Failed: map[string]int64{"events": 3, "secret-tenant": 4}, RetrievalsAbandoned: 5}, nil
	})
	text = scrape()
	if !strings.Contains(text, "cratectl_recovery_health_readable 0\n") || strings.Contains(text, "cratectl_storage_damaged") {
		t.Fatal("an unreadable state looked healthy", text)
	}
	failing = false
	text = scrape()
	for _, want := range []string{`cratectl_cache_answers_total{answer="hit"} 7`, `cratectl_cache_answers_total{answer="failed"} 0`, "cratectl_transfer_tenants 2", "cratectl_transfer_largest_share 12",
		"cratectl_transfer_share_limited_total 3", "cratectl_fills_in_flight 1", "cratectl_fill_capacity 4", "cratectl_recovery_health_readable 1", `cratectl_storage_damaged{finding="missing"} 1`,
		`cratectl_storage_damaged{finding="corrupt"} 0`, "cratectl_integrity_schedules_overdue 2", `cratectl_jobs_failed{queue="events"} 3`, `cratectl_jobs_failed{queue="other"} 4`, "cratectl_retrievals_abandoned 5"} {
		if !strings.Contains(text, want+"\n") {
			t.Fatal("lacks", want, text)
		}
	}
	raw, err := metrics.OTLPRequest(time.Now(), "one")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cratectl.cache.answers"`, `"cratectl.policy.withheld"`, `"cratectl.transfer.share.limited"`, `"cratectl.storage.damaged"`, `"cratectl.retrievals.abandoned"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatal("OTLP lacks", want)
		}
	}
	if strings.Contains(text+string(raw), "secret-tenant") {
		t.Fatal("a label outside the fixed set was reported")
	}
}
