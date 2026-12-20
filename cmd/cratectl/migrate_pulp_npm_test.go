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

// Each source reads only the formats the importer can list from it: npm
// from Nexus and Pulp but not Artifactory, whose npm listing would be
// empty.
func TestReadsFormatPerSource(t *testing.T) {
	for _, c := range []struct {
		kind, format string
		want         bool
	}{
		{"nexus", "npm", true}, {"pulp", "npm", true}, {"artifactory", "npm", false},
		{"nexus", "pypi", true}, {"pulp", "pypi", false}, {"pulp", "python", true}, {"nexus", "python", false},
		{"pulp", "deb", true}, {"nexus", "deb", false}, {"pulp", "gem", true}, {"artifactory", "gem", false},
		{"pulp", "maven", true}, {"artifactory", "maven", true}, {"nexus", "maven2", true}, {"pulp", "file", true},
		{"pulp", "ansible", true}, {"nexus", "ansible", false}, {"pulp", "hugging_face", false}, {"nexus", "unknown", false},
	} {
		if got := readsFormat(c.kind, c.format); got != c.want {
			t.Errorf("%s %s: %v", c.kind, c.format, got)
		}
	}
}

// A Pulp Hugging Face repository only caches the Hub; the plan says to
// proxy the Hub instead (ADR 0227).
func TestUnreadReasonNamesTheHuggingFaceProxy(t *testing.T) {
	if got := unreadReason("pulp", "hugging_face"); !strings.Contains(got, "Hugging Face proxy") {
		t.Fatal(got)
	}
	if got := unreadReason("artifactory", "npm"); got != "the npm format is not yet supported by this importer" {
		t.Fatal(got)
	}
}

func TestPulpNPMAssetsUseTarballPathsAndArtifactDigests(t *testing.T) {
	pkg := func(name, version, relative, href string) map[string]any {
		return map[string]any{"name": name, "version": version, "relative_path": relative, "artifact": href, "pulp_created": "2026-12-20T00:00:00Z"}
	}
	packages := []map[string]any{pkg("words", "1.0.0", "words/-/words-1.0.0.tgz", "/pulp/api/v3/artifacts/a/"), pkg("@acme/greeter", "2.0.0-beta.1", "@acme/greeter/-/greeter-2.0.0-beta.1.tgz", "/pulp/api/v3/artifacts/b/")}
	digests := map[string]string{"/pulp/api/v3/artifacts/a/": strings.Repeat("a", 64), "/pulp/api/v3/artifacts/b/": strings.Repeat("b", 64)}
	mux := http.NewServeMux()
	mux.HandleFunc("/pulp/api/v3/content/npm/packages/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": packages})
	})
	mux.HandleFunc("/pulp/api/v3/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sha256": digests[r.URL.Path], "size": 9})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	assets, err := pulpNPMAssets(context.Background(), source, "npm-src", "/v/1/")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range assets {
		got = append(got, a.Path+" <- "+a.Download+" "+a.SHA256[:1])
		if target, derived := migrationTarget("npm", a.Path); derived || target == "" {
			t.Error("the tarball path is not one migrationTarget maps", a.Path)
		}
	}
	if want := "@acme/greeter/-/greeter-2.0.0-beta.1.tgz <- @acme/greeter/-/greeter-2.0.0-beta.1.tgz b|words/-/words-1.0.0.tgz <- words/-/words-1.0.0.tgz a"; strings.Join(got, "|") != want {
		t.Fatal(got)
	}
	for why, bad := range map[string]map[string]any{
		"a repeated version":          pkg("words", "1.0.0", "other.tgz", "/pulp/api/v3/artifacts/a/"),
		"an unusable name":            pkg("../words", "1.0.0", "x.tgz", "/pulp/api/v3/artifacts/a/"),
		"a version with a path":       pkg("words", "1.0/..", "x.tgz", "/pulp/api/v3/artifacts/a/"),
		"an escaping relative path":   pkg("other", "1.0.0", "../../etc/passwd", "/pulp/api/v3/artifacts/a/"),
		"an absolute relative path":   pkg("other", "1.0.0", "/etc/passwd", "/pulp/api/v3/artifacts/a/"),
		"an artifact without digests": pkg("other", "1.0.0", "other/-/other-1.0.0.tgz", "/pulp/api/v3/artifacts/none/"),
	} {
		packages = append(packages, bad)
		if _, err := pulpNPMAssets(context.Background(), source, "npm-src", "/v/1/"); err == nil {
			t.Error("accepted", why)
		}
		packages = packages[:2]
	}
}
