// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func nugetNupkgFixture(t *testing.T, id, version string) ([]byte, []byte) {
	t.Helper()
	manifest := []byte(`<?xml version="1.0" encoding="utf-8"?><package><metadata><id>` + id + `</id><version>` + version + `</version><authors>cratectl fixture</authors><description>Owned inert package</description></metadata></package>`)
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, entry := range []struct {
		name string
		data []byte
	}{{id + ".nuspec", manifest}, {"content/owned.txt", []byte("Owned cratectl package fixture; never executed.\n")}} {
		w, e := z.Create(entry.name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(entry.data); e != nil {
			t.Fatal(e)
		}
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes(), manifest
}

func nugetMultipart(t *testing.T, data []byte, extras int) ([]byte, string) {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	p, e := w.CreateFormFile("ignored-field", "../../ignored.nupkg")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Write(data); e != nil {
		t.Fatal(e)
	}
	for n := 0; n < extras; n++ {
		if e = w.WriteField("ignored", "Not package metadata."); e != nil {
			t.Fatal(e)
		}
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes(), w.FormDataContentType()
}

func TestNuGetCredentialIsScopedAndUnambiguous(t *testing.T) {
	apiKey, bearer := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, tc := range []struct {
		method, path string
		keys         []string
		want         string
		bad          bool
	}{
		{"PUT", "/nuget/owned/api/v2/package", []string{apiKey}, apiKey, false},
		{"PUT", "/nuget/owned/api/v2/package/", []string{apiKey}, apiKey, false},
		{"PUT", "/nuget/owned/api/v2/package", nil, "", true},
		{"PUT", "/nuget/owned/api/v2/package", []string{apiKey, apiKey}, "", true},
		{"PUT", "/nuget/owned/api/v2/package", []string{apiKey + "," + apiKey}, "", true},
		{"GET", "/nuget/owned/index.json", []string{apiKey}, bearer, false},
		{"PUT", "/api/v1/repositories", []string{apiKey}, bearer, false},
		{"PUT", "/npm/owned/api/v2/package", []string{apiKey}, bearer, false},
		{"POST", "/nuget/owned/api/v2/package", []string{apiKey}, bearer, false},
		{"DELETE", "/nuget/owned/api/v2/package/Owned.Package/1.0", []string{apiKey}, apiKey, false},
		{"POST", "/nuget/owned/api/v2/package/Owned.Package/1.0/", []string{apiKey}, apiKey, false},
		{"DELETE", "/nuget/owned/api/v2/package/Owned.Package/1.0", nil, "", true},
		{"POST", "/nuget/owned/api/v2/package/Owned.Package/1.0", []string{apiKey, apiKey}, "", true},
		{"DELETE", "/npm/owned/api/v2/package/Owned.Package/1.0", []string{apiKey}, bearer, false},
		{"DELETE", "/nuget/owned/api/v2/package/Owned.Package/1.0/extra", []string{apiKey}, bearer, false},
		{"GET", "/nuget/owned/api/v2/package/Owned.Package/1.0", []string{apiKey}, bearer, false},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+bearer)
		for _, key := range tc.keys {
			r.Header.Add("X-NuGet-ApiKey", key)
		}
		got, e := requestCredential(r)
		if got != tc.want || (e != nil) != tc.bad {
			t.Fatal("credential scope or ambiguity changed", tc.method, tc.path)
		}
	}
}

func TestNuGetListingHTTPBoundary(t *testing.T) {
	s := New(nil, nil, "https://registry.example")
	for _, tc := range []struct {
		method, body string
		want         int
	}{
		{"GET", "", 405}, {"PUT", "", 405},
		{"DELETE", "unexpected", 400}, {"POST", "unexpected", 400},
	} {
		r := httptest.NewRequest(tc.method, "/nuget/owned/api/v2/package/Owned.Package/1.0", strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		s.nuget(w, r, store.Identity{}, store.Repository{Name: "owned", Mode: "hosted"}, "api/v2/package/Owned.Package/1.0")
		if w.Code != tc.want {
			t.Fatal("listing method/body boundary", tc.method, w.Code)
		}
	}
}

func TestNuGetDiscoveryUsesConfiguredAuthority(t *testing.T) {
	s := New(nil, nil, "https://registry.example/base")
	for _, method := range []string{"GET", "HEAD"} {
		r := httptest.NewRequest(method, "http://poison.example/nuget/owned/index.json", nil)
		w := httptest.NewRecorder()
		s.nuget(w, r, store.Identity{}, store.Repository{Name: "owned", Mode: "hosted"}, "index.json")
		if w.Code != 200 || w.Header().Get("ETag") == "" {
			t.Fatal("discovery", w.Code)
		}
		if method == "HEAD" {
			if w.Body.Len() != 0 {
				t.Fatal("HEAD leaked response body")
			}
			continue
		}
		var document struct {
			Version   string `json:"version"`
			Resources []struct {
				ID            string          `json:"@id"`
				Types         json.RawMessage `json:"@type"`
				ClientVersion string          `json:"clientVersion"`
			} `json:"resources"`
		}
		if json.Unmarshal(w.Body.Bytes(), &document) != nil || document.Version != "3.0.0" || len(document.Resources) != 5 {
			t.Fatal("discovery resources")
		}
		for _, resource := range document.Resources {
			if !strings.HasPrefix(resource.ID, "https://registry.example/base/nuget/owned/") {
				t.Fatal("request Host influenced discovery")
			}
		}
		// What Chocolatey looks for has the version from which clients may use it.
		if last := document.Resources[4]; last.ID != "https://registry.example/base/nuget/owned/registration/" || string(last.Types) != `"RegistrationsBaseUrl/Versioned"` || last.ClientVersion != "4.3.0-alpha" {
			t.Fatal("versioned registrations", last)
		}
		foundSearch := false
		for _, resource := range document.Resources {
			if strings.HasSuffix(resource.ID, "/query") {
				var types []string
				if json.Unmarshal(resource.Types, &types) != nil {
					t.Fatal("search aliases must share one resource")
				}
				foundSearch = len(types) == 3 && types[0] == "SearchQueryService" && types[1] == "SearchQueryService/3.0.0-beta" && types[2] == "SearchQueryService/3.0.0-rc"
			}
		}
		if !foundSearch {
			t.Fatal("search discovery lacks the actual SDK-supported resource type")
		}
	}
	s.PublicURL = "https://registry.example/?credential=unsafe"
	w := httptest.NewRecorder()
	s.nuget(w, httptest.NewRequest("GET", "/", nil), store.Identity{}, store.Repository{Name: "owned", Mode: "hosted"}, "index.json")
	if w.Code != 503 {
		t.Fatal("invalid configured public URL accepted")
	}
}

func TestNuGetMalformedPublicationCannotCommit(t *testing.T) {
	b, e := blob.New(t.TempDir(), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	s := New(nil, b, "https://localhost:38443") // No database: rejection must precede publication.
	valid, _ := nugetNupkgFixture(t, "Owned.Package", "1.0")
	for _, tc := range []struct {
		data  []byte
		extra int
	}{
		{[]byte("not a package"), 0},
		{valid, 128},
	} {
		body, contentType := nugetMultipart(t, tc.data, tc.extra)
		r := httptest.NewRequest("PUT", "/", bytes.NewReader(body)).WithContext(context.Background())
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		s.nugetPush(w, r, store.Identity{Tenant: "owned"}, store.Repository{Name: "owned", Mode: "hosted"})
		if w.Code != 400 {
			t.Fatal("malformed publication accepted", w.Code)
		}
	}
	body, contentType := nugetMultipart(t, valid, 0)
	for _, tc := range []struct {
		body  []byte
		limit int64
		code  int
	}{{body[:len(body)-8], 64 << 20, 400}, {body, 32, 413}, {append(append([]byte(nil), body...), bytes.Repeat([]byte{'x'}, (1<<20)+1)...), int64(len(valid)), 413}} {
		s.NuGetUploadBytes = tc.limit
		r := httptest.NewRequest("PUT", "/", bytes.NewReader(tc.body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		s.nugetPush(w, r, store.Identity{Tenant: "owned"}, store.Repository{Name: "owned", Mode: "hosted"})
		if w.Code != tc.code {
			t.Fatal("incomplete or oversized multipart publication accepted", w.Code, tc.code)
		}
	}
}

// A NuGet proxy reads a version's publication time from its registration
// leaf, compressed or not, as nuget.org's gzip hives serve it. An unlisted
// version's 1900, a missing leaf, an unknown encoding and a proxy without a
// registration resource state no time.
func TestNuGetPublishedReadsRegistrationLeaves(t *testing.T) {
	leaf := func(published string) []byte {
		raw, _ := json.Marshal(map[string]any{"listed": true, "published": published})
		return raw
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/registration/words/1.0.0.json":
			var compressed bytes.Buffer
			z := gzip.NewWriter(&compressed)
			z.Write(leaf("2020-01-01T00:00:00+00:00"))
			z.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(compressed.Bytes())
		case "/registration/words/2.0.0.json":
			w.Write(leaf("1900-01-01T00:00:00+00:00"))
		case "/registration/words/3.0.0.json":
			w.Header().Set("Content-Encoding", "br")
			w.Write(leaf("2021-01-01T00:00:00+00:00"))
		case "/registration/words/4.0.0.json":
			w.Write(leaf("2022-06-01T12:30:00.123+02:00"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	s := &Server{PrivateUpstreamNetworks: []string{"127.0.0.1/32"}, NativeMetadataBytes: 1 << 20}
	repo := store.Repository{Name: "nuget-proxy", Format: "nuget", Mode: "proxy",
		Settings: store.RepositorySettings{NuGetRegistration: &upstream.Config{URL: origin.URL + "/registration/", Networks: s.PrivateUpstreamNetworks}}}
	at := func(version string) *time.Time {
		return s.nugetPublished(context.Background(), store.Identity{Tenant: "t"}, repo, store.NuGetProxyCoordinate{ID: "words", Version: version})
	}
	if got := at("1.0.0"); got == nil || !got.Equal(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("gzip leaf", got)
	}
	if got := at("4.0.0"); got == nil || !got.Equal(time.Date(2022, 6, 1, 10, 30, 0, 123e6, time.UTC)) || got.Location() != time.UTC {
		t.Fatal("offset leaf", got)
	}
	for _, version := range []string{"2.0.0", "3.0.0", "5.0.0"} {
		if got := at(version); got != nil {
			t.Fatal("stated a time", version, got)
		}
	}
	repo.Settings.NuGetRegistration = nil
	if got := at("1.0.0"); got != nil {
		t.Fatal("a proxy without a registration resource stated a time", got)
	}
}
