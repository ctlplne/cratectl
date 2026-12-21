//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// With neither nupkg downloaded, the flat listing and remote registration
// must both survive the process restart. Every lookup uses a new client cache.
func TestNuGetProxyRegistrationsAcrossDaemonRestartWithStockDotnet(t *testing.T) {
	const tenant, proxy, group = "nuget-registration-restart", "cratectl-nuget-proxy", "cratectl-nuget-group"
	f := newReclaimProcesses(t, tenant)
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, "nuget-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	var flat, registrations, refused atomic.Int64
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			refused.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/flat/fixture.words/index.json":
			flat.Add(1)
			_, _ = io.WriteString(w, `{"versions":["1.0.0","2.0.0"]}`)
		case "/registration/fixture.words/index.json":
			registrations.Add(1)
			_, _ = io.WriteString(w, `{"count":1,"items":[{"count":2,"items":[{"catalogEntry":{"id":"Fixture.Words","version":"1.0.0"}},{"catalogEntry":{"id":"Fixture.Words","version":"2.0.0"}}]}]}`)
		default:
			t.Error("unexpected upstream request", r.URL.Path)
			w.WriteHeader(404)
		}
	})}}
	origin.Start()
	defer origin.Close()
	process := f.serve("nuget-before")
	networks := []string{"::1/128"}
	for _, repo := range []store.Repository{
		{Name: proxy, Format: "nuget", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream:          &upstream.Config{URL: origin.URL + "/flat/", Networks: networks},
			NuGetRegistration: &upstream.Config{URL: origin.URL + "/registration/", Networks: networks},
			Cache:             store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1}}},
		{Name: group, Format: "nuget", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy}}},
	} {
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	expect := func(repo string) {
		t.Helper()
		found, err := newDotnetPackageSearch(t, f.url())(repo, reader, "Fixture.Words", "--exact-match")
		if err != nil || strings.Join(found, " ") != "Fixture.Words@1.0.0 Fixture.Words@2.0.0" {
			t.Fatal(repo, found, err)
		}
	}
	expect(proxy)
	if flat.Load() != 1 || registrations.Load() != 1 {
		t.Fatal("unexpected initial requests", flat.Load(), registrations.Load())
	}
	offline.Store(true)
	stopProcess(t, process)
	f.serve("nuget-after")
	expect(group)
	expect(proxy)
	if refused.Load() != 0 {
		t.Fatal("warm client contacted offline origin", refused.Load())
	}
}
