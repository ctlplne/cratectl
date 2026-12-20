//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A NuGet proxy configured with its remote's registration resource serves
// registrations (ADR 0215). The origin gzips its registrations, as nuget.org
// does, and pages them: one page inline, one fetched. The proxy describes
// versions it has not stored by the remote's catalog entries, under its own
// URLs, dependency registrations included; versions it has stored by their
// own nuspec, without contacting the origin, so they still resolve while the
// remote registrations are down. It lists only what its flat container lists
// under current policy; a version the remote's registrations cannot describe
// during an outage fails the whole index rather than vanish from it, while a
// stored version's own leaf still resolves, and a remote entry naming another
// package is refused. A group over the proxy
// serves the same entries under its own URLs, and a reader without a grant
// reaches neither the proxy nor the origin.
func TestNuGetProxyRegistrationsFromRemoteAndStoredPackages(t *testing.T) {
	s, schema, token, admin := schemaServer(t)
	s.PublicURL = "https://127.0.0.1:38443"
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const name, group, id, key = "cratectl-nuget-registration-proxy", "cratectl-nuget-registration-group", "Fixture.Words", "fixture.words"
	native, groupNative := "/nuget/"+name+"/", "/nuget/"+group+"/"
	packages := map[string][]byte{"1.0.0": nugetPackage(t, id, "1.0.0", "Fixture.Base", "one\n"), "2.0.0": nugetPackage(t, id, "2.0.0", "Fixture.Base", "two\n"),
		"3.0.0": nugetPackage(t, id, "3.0.0", "Fixture.Base", "three\n")}
	var registrations atomic.Int64
	var outage, third atomic.Bool
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	var originURL string
	catalogEntry := func(entryID, version string) map[string]any {
		return map[string]any{"@id": originURL + "/registration/" + key + "/" + version + "/catalog.json", "id": entryID, "version": version, "listed": true,
			"published": "2021-02-03T04:05:06.789+00:00", "description": "remote description " + version, "authors": []string{"First", "Second"},
			"tags": []string{"words", "fixture"}, "projectUrl": "https://example.com/words", "licenseExpression": "MIT",
			"dependencyGroups": []map[string]any{{"targetFramework": "net10.0", "dependencies": []map[string]string{{"id": "Fixture.Base", "range": "[1.0.0, )"}}}}}
	}
	leaf := func(entryID, version string) map[string]any {
		return map[string]any{"@id": originURL + "/registration/" + key + "/" + version + ".json", "catalogEntry": catalogEntry(entryID, version),
			"packageContent": originURL + "/flat/" + key + "/" + version + "/" + key + "." + version + ".nupkg"}
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var document any
		switch path := r.URL.Path; {
		case path == "/flat/"+key+"/index.json":
			versions := []string{"1.0.0", "2.0.0"}
			if third.Load() {
				versions = append(versions, "3.0.0")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"versions": versions})
			return
		case path == "/flat/fixture.liar/index.json":
			_, _ = w.Write([]byte(`{"versions":["1.0.0"]}`))
			return
		case strings.HasPrefix(path, "/flat/"+key+"/"):
			version := strings.Split(strings.TrimPrefix(path, "/flat/"+key+"/"), "/")[0]
			if data, ok := packages[version]; ok && strings.HasSuffix(path, ".nupkg") {
				_, _ = w.Write(data)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		case strings.HasPrefix(path, "/registration/"):
			registrations.Add(1)
			if outage.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			switch path {
			case "/registration/" + key + "/index.json":
				pages := []map[string]any{
					{"@id": originURL + "/registration/" + key + "/index.json#page/1.0.0/1.0.0", "count": 1, "lower": "1.0.0", "upper": "1.0.0", "items": []any{leaf(id, "1.0.0")}},
					{"@id": originURL + "/registration/" + key + "/page/2.0.0/3.0.0.json", "count": 2, "lower": "2.0.0", "upper": "3.0.0"}}
				document = map[string]any{"count": len(pages), "items": pages}
			case "/registration/" + key + "/page/2.0.0/3.0.0.json":
				document = map[string]any{"count": 2, "items": []any{leaf(id, "2.0.0"), leaf(id, "3.0.0")}}
			case "/registration/fixture.liar/index.json":
				document = map[string]any{"count": 1, "items": []any{map[string]any{"items": []any{leaf("Fixture.Other", "1.0.0")}}}}
			default:
				w.WriteHeader(http.StatusNotFound)
				return
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, _ := json.Marshal(document)
		var compressed bytes.Buffer
		z := gzip.NewWriter(&compressed)
		_, _ = z.Write(raw)
		_ = z.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(compressed.Bytes())
	})}}
	origin.Start()
	defer origin.Close()
	originURL = origin.URL
	networks := []string{"127.0.0.1/32"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: name, Format: "nuget", Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{
			Upstream:          &upstream.Config{URL: origin.URL + "/flat/", Networks: networks},
			NuGetRegistration: &upstream.Config{URL: origin.URL + "/registration/", Networks: networks},
			Cache:             store.CacheSettings{FreshSeconds: 600, StaleSeconds: 600, NegativeSeconds: 1}}},
		store.Repository{Name: group, Format: "nuget", Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{name}}})
	ctx := context.Background()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, schema.OwnerDSN, admin.Tenant, "cratectl-nuget-registration-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	get := func(credential, path string, status int, headers ...string) []byte {
		t.Helper()
		w := nugetHTTP(t, s, credential, "GET", path, nil, "", headers...)
		body := w.Body.Bytes()
		if w.Header().Get("Content-Encoding") == "gzip" {
			z, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if body, err = io.ReadAll(z); err != nil {
				t.Fatal(err)
			}
		}
		if w.Code != status {
			t.Fatalf("GET %s returned %d, want %d: %.600s", path, w.Code, status, body)
		}
		return body
	}
	type entry struct {
		ID             string `json:"@id"`
		PackageContent string `json:"packageContent"`
		Registration   string `json:"registration"`
		CatalogEntry   struct {
			ID               string `json:"id"`
			Version          string `json:"version"`
			Description      string `json:"description"`
			Authors          string `json:"authors"`
			Published        string `json:"published"`
			DependencyGroups []struct {
				Dependencies []struct{ ID, Range, Registration string } `json:"dependencies"`
			} `json:"dependencyGroups"`
		} `json:"catalogEntry"`
	}
	index := func(root, path string) map[string]entry {
		t.Helper()
		var document struct {
			Items []struct {
				Items []entry `json:"items"`
			} `json:"items"`
		}
		if err := json.Unmarshal(get(token, path, 200), &document); err != nil {
			t.Fatal(err)
		}
		out := map[string]entry{}
		for _, page := range document.Items {
			for _, e := range page.Items {
				out[e.CatalogEntry.Version] = e
				base := s.PublicURL + root + "registration/" + key + "/"
				content := s.PublicURL + root + "flat/" + key + "/" + e.CatalogEntry.Version + "/" + key + "." + e.CatalogEntry.Version + ".nupkg"
				if e.ID != base+e.CatalogEntry.Version+".json" || e.PackageContent != content || e.Registration != base+"index.json" || e.CatalogEntry.ID != id ||
					len(e.CatalogEntry.DependencyGroups) != 1 || len(e.CatalogEntry.DependencyGroups[0].Dependencies) != 1 ||
					e.CatalogEntry.DependencyGroups[0].Dependencies[0].Registration != s.PublicURL+root+"registration/fixture.base/index.json" {
					t.Fatalf("an entry escaped the serving repository's URLs: %+v", e)
				}
			}
		}
		return out
	}
	var service struct {
		Resources []struct {
			ID   string `json:"@id"`
			Type string `json:"@type"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(get(token, native+"index.json", 200), &service); err != nil || len(service.Resources) != 2 ||
		service.Resources[1].ID != s.PublicURL+native+"registration/" || service.Resources[1].Type != "RegistrationsBaseUrl/3.6.0" {
		t.Fatal("the proxy did not advertise its registrations", service, err)
	}
	get(reader, native+"registration/"+key+"/index.json", 403)
	get(reader, groupNative+"registration/"+key+"/index.json", 403)
	if registrations.Load() != 0 {
		t.Fatal("an unauthorized registration read reached the origin")
	}

	// Nothing stored: both listed versions come from the remote's pages.
	remote := index(native, native+"registration/"+key+"/index.json")
	if len(remote) != 2 || remote["1.0.0"].CatalogEntry.Description != "remote description 1.0.0" || remote["2.0.0"].CatalogEntry.Description != "remote description 2.0.0" ||
		remote["1.0.0"].CatalogEntry.Authors != "First, Second" || remote["1.0.0"].CatalogEntry.Published != "2021-02-03T04:05:06.789+00:00" ||
		remote["2.0.0"].CatalogEntry.DependencyGroups[0].Dependencies[0].Range != "[1.0.0, )" {
		t.Fatalf("remote entries %+v", remote)
	}
	if registrations.Load() != 2 {
		t.Fatal("the proxy did not read the remote index and its separate page once each", registrations.Load())
	}
	var leafDocument map[string]any
	if err := json.Unmarshal(get(token, native+"registration/"+key+"/2.0.0.json", 200), &leafDocument); err != nil ||
		leafDocument["catalogEntry"] != s.PublicURL+native+"registration/"+key+"/2.0.0/catalog.json" {
		t.Fatal("registration leaf", leafDocument, err)
	}
	get(token, native+"registration/"+key+"/2.0.0/catalog.json", 200)
	get(token, native+"registration/"+key+"/9.0.0.json", 404)

	// Stored versions are described by their own nuspec, from no origin
	// request; a denied one is withheld like its flat-container listing.
	for _, version := range []string{"1.0.0", "2.0.0"} {
		if got := get(token, native+"flat/"+key+"/"+version+"/"+key+"."+version+".nupkg", 200); !bytes.Equal(got, packages[version]) {
			t.Fatal("package bytes through the proxy", version)
		}
	}
	decide := func(version, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, name, store.NuGetPath(key, version), crypt.Digest(packages[version]), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("2.0.0", "denied")
	before := registrations.Load()
	stored := index(native, native+"registration/"+key+"/index.json")
	if len(stored) != 1 || stored["1.0.0"].CatalogEntry.Description != "Inert replication fixture" || registrations.Load() != before {
		t.Fatalf("stored entries %+v after %d origin registration reads", stored, registrations.Load()-before)
	}
	get(token, native+"registration/"+key+"/2.0.0.json", 404)
	if string(get(token, native+"flat/"+key+"/index.json", 200)) != `{"versions":["1.0.0"]}` {
		t.Fatal("the flat container and registrations disagree")
	}
	decide("2.0.0", "allowed")
	outage.Store(true)
	if stored = index(native, native+"registration/"+key+"/index.json"); len(stored) != 2 || stored["2.0.0"].CatalogEntry.Description != "Inert replication fixture" {
		t.Fatalf("stored versions did not resolve during a registration outage: %+v", stored)
	}

	// A newly listed version the remote cannot describe fails the index;
	// a stored version's own leaf and catalog entry still resolve.
	third.Store(true)
	get(token, native+"registration/"+key+"/index.json", 502, "Cache-Control", "no-cache")
	before = registrations.Load()
	var catalog map[string]any
	if err := json.Unmarshal(get(token, native+"registration/"+key+"/1.0.0/catalog.json", 200), &catalog); err != nil || catalog["description"] != "Inert replication fixture" {
		t.Fatal("a stored version's catalog entry during the outage", catalog, err)
	}
	get(token, native+"registration/"+key+"/1.0.0.json", 200)
	get(token, native+"registration/"+key+"/3.0.0.json", 502)
	if registrations.Load() != before+1 {
		t.Fatal("stored versions' reads contacted the origin", registrations.Load()-before)
	}
	outage.Store(false)
	if refreshed := index(native, native+"registration/"+key+"/index.json"); len(refreshed) != 3 || refreshed["3.0.0"].CatalogEntry.Description != "remote description 3.0.0" ||
		refreshed["1.0.0"].CatalogEntry.Description != "Inert replication fixture" {
		t.Fatalf("after recovery %+v", refreshed)
	}
	get(token, native+"registration/fixture.liar/index.json", 502)

	// The group serves its member's entries under its own URLs.
	if through := index(groupNative, groupNative+"registration/"+key+"/index.json"); len(through) != 3 || through["2.0.0"].CatalogEntry.Description != "Inert replication fixture" {
		t.Fatalf("group entries %+v", through)
	}
}
