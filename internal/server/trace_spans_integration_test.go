//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/observability"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// With tracing enabled, the server's own work records child spans of each
// traced request (ADR 0162): a hosted read shows its database transactions
// and the blob read, and a proxy fill also shows its upstream request and
// blob write. Child spans carry fixed names only, never the request's path,
// tenant or repository.
func TestTracedRequestsRecordDatabaseStorageAndUpstreamChildSpans(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/origin/traced/remote.txt" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("remote bytes for a traced fill\n"))
	}))
	defer origin.Close()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	mavenRepositories(t, s, admin, store.Repository{Name: "traced-hosted", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "traced-proxy", Format: "generic", Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/origin/", Networks: s.PrivateUpstreamNetworks},
				Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 3600, NegativeSeconds: 60}}})
	mavenPut(t, s, token, "traced-hosted", "traced/local.txt", "hosted bytes for a traced read\n")
	metrics, err := observability.NewCollector(s, func() (int, int, uint64) { return 0, 16, 0 })
	if err != nil {
		t.Fatal(err)
	}
	if err := metrics.EnableTracing(1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/r/traced-hosted/traced/local.txt", "/r/traced-proxy/traced/remote.txt"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		metrics.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("traced read", path, w.Code, w.Body.String())
		}
	}
	body, count, err := metrics.OTLPTracesRequest("traced-server")
	if err != nil || count == 0 {
		t.Fatal("spans", count, err)
	}
	for _, secret := range []string{"traced-hosted", "traced-proxy", "local.txt", "remote.txt", admin.Tenant} {
		if strings.Contains(string(body), secret) {
			t.Fatal("a span exposed request data", secret)
		}
	}
	var request struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []struct {
					SpanID       string `json:"spanId"`
					ParentSpanID string `json:"parentSpanId"`
					Name         string `json:"name"`
					Kind         int    `json:"kind"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		t.Fatal(err)
	}
	// Each request span, in order, and the names of its children.
	var requests []string
	children := map[string]map[string]int{}
	for _, s := range request.ResourceSpans[0].ScopeSpans[0].Spans {
		if s.ParentSpanID == "" {
			if s.Name != "GET files" || s.Kind != 2 {
				t.Fatal("request span", s)
			}
			requests = append(requests, s.SpanID)
			continue
		}
		if children[s.ParentSpanID] == nil {
			children[s.ParentSpanID] = map[string]int{}
		}
		children[s.ParentSpanID][s.Name+"/"+map[int]string{1: "internal", 3: "client"}[s.Kind]]++
	}
	if len(requests) != 2 {
		t.Fatal("request spans", requests)
	}
	hosted, proxy := children[requests[0]], children[requests[1]]
	if hosted["db.transaction/internal"] == 0 || hosted["blob.read/internal"] == 0 || hosted["upstream.request/client"] != 0 || hosted["blob.write/internal"] != 0 {
		t.Fatal("hosted read children", hosted)
	}
	if proxy["db.transaction/internal"] == 0 || proxy["upstream.request/client"] != 1 || proxy["blob.write/internal"] == 0 {
		t.Fatal("proxy fill children", proxy)
	}
	t.Logf("hosted read: %v; proxy fill: %v", hosted, proxy)
}
