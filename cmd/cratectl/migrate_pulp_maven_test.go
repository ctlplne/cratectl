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

func TestPulpMavenAssetsUseMavenPathsAndArtifactDigests(t *testing.T) {
	file := func(group, artifact string, version any, name, href string) map[string]any {
		return map[string]any{"group_id": group, "artifact_id": artifact, "version": version, "filename": name, "artifact": href, "pulp_created": "2026-12-20T00:00:00Z"}
	}
	artifacts := []map[string]any{file("dev.cratectl", "lib", "1.0", "lib-1.0.jar", "/pulp/api/v3/artifacts/a/"), file("dev.cratectl", "lib", "1.0", "lib-1.0.pom", "/pulp/api/v3/artifacts/b/")}
	// Pulp's own .meta/prefixes.txt belongs to no coordinate and is left out.
	metadata := []map[string]any{file("dev.cratectl", "lib", nil, "maven-metadata.xml", "/pulp/api/v3/artifacts/c/"), file("", "", nil, ".meta/prefixes.txt", "/pulp/api/v3/artifacts/c/")}
	digests := map[string]string{"/pulp/api/v3/artifacts/a/": strings.Repeat("a", 64), "/pulp/api/v3/artifacts/b/": strings.Repeat("b", 64), "/pulp/api/v3/artifacts/c/": strings.Repeat("c", 64)}
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, results any) {
		json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": results})
	}
	mux.HandleFunc("/pulp/api/v3/content/maven/artifact/", func(w http.ResponseWriter, r *http.Request) { page(w, artifacts) })
	mux.HandleFunc("/pulp/api/v3/content/maven/metadata/", func(w http.ResponseWriter, r *http.Request) { page(w, metadata) })
	mux.HandleFunc("/pulp/api/v3/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sha256": digests[r.URL.Path], "size": 7})
	})
	mux.HandleFunc("/pulp/api/v3/repositories/", func(w http.ResponseWriter, r *http.Request) {
		page(w, []any{map[string]any{"name": "models", "pulp_href": "/pulp/api/v3/repositories/hugging_face/hugging-face/h1/", "latest_version_href": "/pulp/api/v3/repositories/hugging_face/hugging-face/h1/versions/1/"}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	assets, err := pulpMavenAssets(context.Background(), source, "libs", "/v/1/")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Path+" "+a.Download+" "+a.SHA256[:1])
	}
	if want := "dev/cratectl/lib/1.0/lib-1.0.jar dev/cratectl/lib/1.0/lib-1.0.jar a|dev/cratectl/lib/1.0/lib-1.0.pom dev/cratectl/lib/1.0/lib-1.0.pom b|dev/cratectl/lib/maven-metadata.xml dev/cratectl/lib/maven-metadata.xml c"; strings.Join(got, "|") != want {
		t.Fatal(got)
	}
	for why, bad := range map[string]map[string]any{
		"a repeated path":              file("dev.cratectl", "lib", "1.0", "lib-1.0.jar", "/pulp/api/v3/artifacts/a/"),
		"an escaping group":            file("dev..cratectl", "lib", "1.0", "x.jar", "/pulp/api/v3/artifacts/a/"),
		"a version with a path":        file("dev.cratectl", "lib", "1.0/..", "x.jar", "/pulp/api/v3/artifacts/a/"),
		"a file name with a slash":     file("dev.cratectl", "lib", "1.0", "a/b.jar", "/pulp/api/v3/artifacts/a/"),
		"an artifact without a digest": file("dev.cratectl", "lib", "2.0", "lib-2.0.jar", "/pulp/api/v3/artifacts/none/"),
		"a file without a coordinate":  file("", "", nil, "prefixes.txt", "/pulp/api/v3/artifacts/c/"),
	} {
		artifacts = append(artifacts, bad)
		if _, err := pulpMavenAssets(context.Background(), source, "libs", "/v/1/"); err == nil {
			t.Error("accepted", why)
		}
		artifacts = artifacts[:2]
	}
	// A repository of a type the importer does not read is an error, not an
	// empty inventory that verify would report complete.
	if _, err := pulpAssets(context.Background(), source, "models"); err == nil || !strings.Contains(err.Error(), "hugging_face content") {
		t.Fatal("an unread Hugging Face repository was inventoried", err)
	}
}
