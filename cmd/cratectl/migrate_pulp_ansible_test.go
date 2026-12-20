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

func TestPulpAnsibleAssetsPlaceCollectionsAndRoles(t *testing.T) {
	item := func(namespace, name, version, href string) map[string]any {
		return map[string]any{"namespace": namespace, "name": name, "version": version, "artifact": href, "pulp_created": "2026-12-20T00:00:00Z"}
	}
	collections := []map[string]any{item("pulpns", "words", "1.0.0", "/pulp/api/v3/artifacts/a/")}
	roles := []map[string]any{item("pulpns", "greeter", "1.0.0", "/pulp/api/v3/artifacts/b/")}
	signatures := 0
	digests := map[string]string{"/pulp/api/v3/artifacts/a/": strings.Repeat("a", 64), "/pulp/api/v3/artifacts/b/": strings.Repeat("b", 64)}
	page := func(w http.ResponseWriter, results any) {
		json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": results})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pulp/api/v3/content/ansible/collection_versions/", func(w http.ResponseWriter, r *http.Request) { page(w, collections) })
	mux.HandleFunc("/pulp/api/v3/content/ansible/roles/", func(w http.ResponseWriter, r *http.Request) { page(w, roles) })
	for _, kind := range []string{"collection_signatures", "collection_marks", "collection_deprecations"} {
		kind := kind
		mux.HandleFunc("/pulp/api/v3/content/ansible/"+kind+"/", func(w http.ResponseWriter, r *http.Request) {
			count := 0
			if kind == "collection_signatures" {
				count = signatures
			}
			json.NewEncoder(w).Encode(map[string]any{"count": count, "next": nil, "results": []any{}})
		})
	}
	mux.HandleFunc("/pulp/api/v3/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sha256": digests[r.URL.Path], "size": 99})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	assets, err := pulpAnsibleAssets(context.Background(), source, "ans-src", "/v/1/")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Path+" <- "+a.Download+" "+a.SHA256[:1])
	}
	if want := "collections/pulpns-words-1.0.0.tar.gz <- pulpns-words-1.0.0.tar.gz a|roles/pulpns/greeter/1.0.0.tar.gz <- pulpns/greeter/1.0.0.tar.gz b"; strings.Join(got, "|") != want {
		t.Fatal(got)
	}
	// A repository holding signatures is refused rather than migrated
	// without them.
	signatures = 2
	if _, err := pulpAnsibleAssets(context.Background(), source, "ans-src", "/v/1/"); err == nil || !strings.Contains(err.Error(), "2 collection_signatures") {
		t.Fatal("signatures were dropped", err)
	}
	signatures = 0
	for why, bad := range map[string]map[string]any{
		"an uppercase namespace":     item("PulpNS", "words", "2.0.0", "/pulp/api/v3/artifacts/a/"),
		"a version with a path":      item("pulpns", "words", "1.0/..", "/pulp/api/v3/artifacts/a/"),
		"a repeated version":         item("pulpns", "words", "1.0.0", "/pulp/api/v3/artifacts/a/"),
		"an artifact without digest": item("pulpns", "other", "1.0.0", "/pulp/api/v3/artifacts/none/"),
	} {
		collections = append(collections, bad)
		if _, err := pulpAnsibleAssets(context.Background(), source, "ans-src", "/v/1/"); err == nil {
			t.Error("accepted", why)
		}
		collections = collections[:1]
	}
	roles = append(roles, item("pulpns", "../escape", "1.0.0", "/pulp/api/v3/artifacts/b/"))
	if _, err := pulpAnsibleAssets(context.Background(), source, "ans-src", "/v/1/"); err == nil {
		t.Error("accepted a role escaping its path")
	}
}
