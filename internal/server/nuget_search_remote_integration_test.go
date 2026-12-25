//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A NuGet proxy that names its remote's search resource forwards a client's
// query, and only its parameters, to it, and keeps of each result the
// versions its flat container lists under current policy, under its own
// URLs; a result left with none is dropped (ADR 0216). A group over a
// hosted repository and the proxy lists each package once, described and
// versioned by the member that owns it: the hosted member's Shared.Words,
// not the remote's. It pages across members, fails with its member's remote
// outage or invalid results, and a reader without a grant reaches neither
// search nor the origin.
func TestNuGetSearchThroughProxiesAndGroups(t *testing.T) {
	s, schema, token, admin := schemaServer(t)
	s.PublicURL = "https://127.0.0.1:38443"
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const proxy, local, group = "cratectl-nuget-search-proxy", "cratectl-nuget-search-local", "cratectl-nuget-search-group"
	packages := map[string][]byte{"fixture.words/1.0.0": nugetPackage(t, "Fixture.Words", "1.0.0", "", "one\n"),
		"gone.words/1.0.0": nugetPackage(t, "Gone.Words", "1.0.0", "", "gone\n")}
	var queries []string
	var mu sync.Mutex
	var searches atomic.Int64
	var outage, invalid atomic.Bool
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path := r.URL.Path; {
		case path == "/query":
			searches.Add(1)
			mu.Lock()
			queries = append(queries, r.URL.RawQuery)
			mu.Unlock()
			if outage.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			id := "Fixture.Words"
			if invalid.Load() {
				id = "not a package id"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"totalHits": 3, "data": []any{
				map[string]any{"id": id, "version": "2.0.0-Beta", "description": "remote words", "authors": []string{"First", "Second"}, "tags": []string{"words"},
					"projectUrl": "https://example.com/words", "iconUrl": "file:///etc/passwd", "totalDownloads": 12345,
					"versions": []any{map[string]any{"version": "1.0.0", "downloads": 1, "@id": "https://elsewhere.example/1.0.0.json"}, map[string]any{"version": "2.0.0-Beta"}}},
				map[string]any{"id": "Shared.Words", "version": "1.0.0", "description": "remote shared", "versions": []any{map[string]any{"version": "1.0.0"}}},
				map[string]any{"id": "Gone.Words", "version": "1.0.0", "description": "remote gone", "versions": []any{map[string]any{"version": "1.0.0"}}}}})
		case path == "/flat/fixture.words/index.json":
			_, _ = w.Write([]byte(`{"versions":["1.0.0","2.0.0-beta"]}`))
		case path == "/flat/shared.words/index.json", path == "/flat/gone.words/index.json":
			_, _ = w.Write([]byte(`{"versions":["1.0.0"]}`))
		case strings.HasSuffix(path, ".nupkg"):
			parts := strings.Split(strings.TrimPrefix(path, "/flat/"), "/")
			if data, ok := packages[parts[0]+"/"+parts[1]]; ok && len(parts) == 3 {
				_, _ = w.Write(data)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	origin.Start()
	defer origin.Close()
	networks := []string{"127.0.0.1/32"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: proxy, Format: "nuget", Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{
			Upstream:          &upstream.Config{URL: origin.URL + "/flat/", Networks: networks},
			NuGetRegistration: &upstream.Config{URL: origin.URL + "/registration/", Networks: networks},
			NuGetSearch:       &upstream.Config{URL: origin.URL + "/query", Networks: networks},
			Cache:             store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1}}},
		store.Repository{Name: local, Format: "nuget", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: group, Format: "nuget", Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{local, proxy}}})
	for _, published := range [][]byte{nugetPackage(t, "Shared.Words", "9.0.0", "", "local shared\n"), nugetPackage(t, "Local.Words", "1.0.0", "", "local\n")} {
		body, contentType := nugetMultipart(t, published, 0)
		if w := nugetHTTP(t, s, token, "PUT", "/nuget/"+local+"/api/v2/package", body, contentType); w.Code != 201 {
			t.Fatal("publish", w.Code, w.Body.String())
		}
	}
	ctx := context.Background()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, schema.OwnerDSN, admin.Tenant, "cratectl-nuget-search-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		ID           string `json:"id"`
		Version      string `json:"version"`
		Description  string `json:"description"`
		Authors      string `json:"authors"`
		IconURL      string `json:"iconUrl"`
		Registration string `json:"registration"`
		Downloads    *int   `json:"totalDownloads"`
		Versions     []struct {
			Version string `json:"version"`
			ID      string `json:"@id"`
		} `json:"versions"`
	}
	search := func(credential, repo, query string, status int) (int64, []result) {
		t.Helper()
		w := nugetHTTP(t, s, credential, "GET", "/nuget/"+repo+"/query?"+query, nil, "")
		if w.Code != status {
			t.Fatalf("search %s?%s returned %d, want %d: %.600s", repo, query, w.Code, status, w.Body.String())
		}
		var page struct {
			TotalHits int64    `json:"totalHits"`
			Data      []result `json:"data"`
		}
		if status == 200 && json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatal("search response", w.Body.String())
		}
		return page.TotalHits, page.Data
	}
	ids := func(results []result) string {
		out := []string{}
		for _, r := range results {
			out = append(out, r.ID+"@"+r.Version)
		}
		return strings.Join(out, " ")
	}
	var service struct {
		Resources []struct {
			ID string `json:"@id"`
		} `json:"resources"`
	}
	if w := nugetHTTP(t, s, token, "GET", "/nuget/"+proxy+"/index.json", nil, ""); json.Unmarshal(w.Body.Bytes(), &service) != nil || len(service.Resources) != 4 ||
		service.Resources[2].ID != s.PublicURL+"/nuget/"+proxy+"/query" {
		t.Fatal("the proxy did not advertise its search", w.Body.String())
	}
	search(reader, proxy, "q=words", 403)
	search(reader, group, "q=words", 403)
	if searches.Load() != 0 {
		t.Fatal("an unauthorized search reached the origin")
	}

	// The proxy forwards exactly the client's query and renames every URL.
	total, results := search(token, proxy, "q=words&skip=0&take=10&prerelease=true&semVerLevel=2.0.0&packageType=&extra=hint", 200)
	if total != 3 || ids(results) != "Fixture.Words@2.0.0-Beta Shared.Words@1.0.0 Gone.Words@1.0.0" || len(queries) != 1 ||
		queries[0] != "prerelease=true&q=words&semVerLevel=2.0.0&skip=0&take=10" {
		t.Fatalf("proxy search %d %s after queries %q", total, ids(results), queries)
	}
	words := results[0]
	if words.Description != "remote words" || words.Authors != "First, Second" || words.IconURL != "" || words.Downloads != nil ||
		words.Registration != s.PublicURL+"/nuget/"+proxy+"/registration/fixture.words/index.json" || len(words.Versions) != 2 ||
		words.Versions[1].ID != s.PublicURL+"/nuget/"+proxy+"/registration/fixture.words/2.0.0-beta.json" {
		t.Fatalf("proxy result %+v", words)
	}

	// Current policy: a denied version leaves the result, and a result with
	// no version left is dropped.
	decide := func(id, version string) {
		t.Helper()
		key := strings.ToLower(id)
		if w := nugetHTTP(t, s, token, "GET", "/nuget/"+proxy+"/flat/"+key+"/"+version+"/"+key+"."+version+".nupkg", nil, ""); w.Code != 200 {
			t.Fatal("fetch through the proxy", id, w.Code, w.Body.String())
		}
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, proxy, store.NuGetPath(key, version), crypt.Digest(packages[key+"/"+version]), "denied")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("Fixture.Words", "1.0.0")
	decide("Gone.Words", "1.0.0")
	if _, results = search(token, proxy, "q=words&prerelease=true&semVerLevel=2.0.0", 200); ids(results) != "Fixture.Words@2.0.0-Beta Shared.Words@1.0.0" ||
		len(results[0].Versions) != 1 {
		t.Fatalf("after denials %s %+v", ids(results), results)
	}

	// The group lists each ID once, from its owner.
	total, results = search(token, group, "q=words&prerelease=true&semVerLevel=2.0.0", 200)
	if total != 5 || ids(results) != "Local.Words@1.0.0 Shared.Words@9.0.0 Fixture.Words@2.0.0-beta" ||
		results[1].Description != "Inert replication fixture" || results[2].Description != "remote words" ||
		results[1].Registration != s.PublicURL+"/nuget/"+group+"/registration/shared.words/index.json" {
		t.Fatalf("group search %d %s %+v", total, ids(results), results)
	}
	if _, results = search(token, group, "q=words&prerelease=true&semVerLevel=2.0.0&skip=1&take=1", 200); ids(results) != "Shared.Words@9.0.0" {
		t.Fatal("group paging", ids(results))
	}
	if _, results = search(token, group, "q=words&skip=5&take=5", 200); len(results) != 0 {
		t.Fatal("a page past the group's results", ids(results))
	}

	// A remote outage or invalid result fails the proxy and the group.
	outage.Store(true)
	search(token, proxy, "q=words", 502)
	search(token, group, "q=words", 502)
	outage.Store(false)
	invalid.Store(true)
	search(token, proxy, "q=words", 502)
	invalid.Store(false)
	search(token, proxy, "q=words", 200)
}
