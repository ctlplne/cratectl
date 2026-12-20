// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPulpGemAssetsFollowTheServedPublication(t *testing.T) {
	const latest = "/pulp/api/v3/repositories/gem/gem/r1/versions/2/"
	served := latest
	gem := func(file, checksum string) map[string]any {
		return map[string]any{"checksum": checksum, "pulp_created": "2026-12-20T00:00:00Z",
			"artifacts": map[string]string{"gems/" + file: "/pulp/api/v3/artifacts/" + file + "/", "quick/Marshal.4.8/" + file + "spec.rz": "/pulp/api/v3/artifacts/spec/"}}
	}
	gems := []map[string]any{gem("words-1.0.0.gem", strings.Repeat("a", 64)), gem("greeter-1.0.0-x86_64-linux.gem", strings.Repeat("b", 64))}
	page := func(w http.ResponseWriter, results any) {
		json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": results})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pulp/api/v3/distributions/gem/gem/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("repository") != "" {
			page(w, []any{})
			return
		}
		page(w, []any{map[string]any{"base_path": "gems", "publication": "/pulp/api/v3/publications/gem/gem/p1/"}})
	})
	mux.HandleFunc("/pulp/api/v3/publications/gem/gem/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pulp/api/v3/publications/gem/gem/p1/" {
			json.NewEncoder(w).Encode(map[string]any{"repository_version": served})
			return
		}
		page(w, []any{map[string]any{"pulp_href": "/pulp/api/v3/publications/gem/gem/p1/"}})
	})
	mux.HandleFunc("/pulp/api/v3/content/gem/gem/", func(w http.ResponseWriter, r *http.Request) { page(w, gems) })
	mux.HandleFunc("/pulp/api/v3/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"size": 4096})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	repo := pulpRepository{Name: "gems", Href: "/pulp/api/v3/repositories/gem/gem/r1/", LatestVersion: latest}
	assets, err := pulpGemAssets(context.Background(), source, "gems", repo)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Path+" "+a.Download+" "+a.SHA256[:1])
	}
	if want := "gems/greeter-1.0.0-x86_64-linux.gem gems/greeter-1.0.0-x86_64-linux.gem b|gems/words-1.0.0.gem gems/words-1.0.0.gem a"; strings.Join(got, "|") != want {
		t.Fatal(got)
	}
	refused := func(why string, change, restore func()) {
		t.Helper()
		change()
		defer restore()
		if _, err := pulpGemAssets(context.Background(), source, "gems", repo); err == nil {
			t.Error("accepted", why)
		}
	}
	refused("a publication of an older version", func() { served = "/pulp/api/v3/repositories/gem/gem/r1/versions/1/" }, func() { served = latest })
	twoFiles := gem("words-1.0.0.gem", strings.Repeat("a", 64))
	twoFiles["artifacts"].(map[string]string)["gems/other-1.0.0.gem"] = "/pulp/api/v3/artifacts/other/"
	for why, bad := range map[string]map[string]any{
		"a gem with two gem files": twoFiles,
		"a gem without a SHA-256":  gem("bare-1.0.0.gem", ""),
		"a hidden gem file":        gem(".hidden.gem", strings.Repeat("c", 64)),
		"a repeated gem":           gem("words-1.0.0.gem", strings.Repeat("a", 64)),
	} {
		refused(why, func() { gems = append(gems, bad) }, func() { gems = gems[:2] })
	}
}
