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

// fakePulpDeb answers the content API a Debian repository's inventory reads:
// one distribution serving a publication, its release components, package
// memberships, packages and artifacts.
type fakePulpDeb struct {
	publication map[string]any
	packages    []map[string]any
	components  []map[string]any
	members     []map[string]any
}

func (f *fakePulpDeb) server(t *testing.T) *httptest.Server {
	t.Helper()
	page := func(w http.ResponseWriter, results any) {
		json.NewEncoder(w).Encode(map[string]any{"next": nil, "results": results})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pulp/api/v3/distributions/deb/apt/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("repository") != "" {
			page(w, []any{})
			return
		}
		page(w, []any{map[string]any{"base_path": "debs", "publication": "/pulp/api/v3/publications/deb/apt/p1/"}})
	})
	mux.HandleFunc("/pulp/api/v3/publications/deb/apt/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pulp/api/v3/publications/deb/apt/p1/" {
			json.NewEncoder(w).Encode(f.publication)
			return
		}
		page(w, []any{map[string]any{"pulp_href": "/pulp/api/v3/publications/deb/apt/p1/"}})
	})
	mux.HandleFunc("/pulp/api/v3/content/deb/packages/", func(w http.ResponseWriter, r *http.Request) { page(w, f.packages) })
	mux.HandleFunc("/pulp/api/v3/content/deb/release_components/", func(w http.ResponseWriter, r *http.Request) { page(w, f.components) })
	mux.HandleFunc("/pulp/api/v3/content/deb/package_release_components/", func(w http.ResponseWriter, r *http.Request) { page(w, f.members) })
	mux.HandleFunc("/pulp/api/v3/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"size": len(r.URL.Path)})
	})
	return httptest.NewServer(mux)
}

func TestPulpDebAssetsFollowTheServedPublication(t *testing.T) {
	const latest = "/pulp/api/v3/repositories/deb/apt/r1/versions/2/"
	pkg := func(href, name, version, arch string) map[string]any {
		return map[string]any{"pulp_href": href, "package": name, "version": version, "architecture": arch, "sha256": strings.Repeat("a", 64),
			"relative_path": "pool/" + name[:1] + "/" + name + "/" + name + "_" + version + "_" + arch + ".deb", "artifact": "/pulp/api/v3/artifacts/" + name + "/", "pulp_created": "2026-12-20T00:00:00Z"}
	}
	f := &fakePulpDeb{
		publication: map[string]any{"repository_version": latest, "simple": true, "structured": false},
		packages:    []map[string]any{pkg("/k/1/", "hello", "1.0-1", "all"), pkg("/k/2/", "base", "2:2.1-3", "amd64")},
		components:  []map[string]any{{"pulp_href": "/rc/main/", "plain_component": "main"}, {"pulp_href": "/rc/contrib/", "plain_component": "contrib"}},
		members:     []map[string]any{{"package": "/k/1/", "release_component": "/rc/main/"}, {"package": "/k/2/", "release_component": "/rc/main/"}, {"package": "/k/2/", "release_component": "/rc/contrib/"}},
	}
	server := f.server(t)
	defer server.Close()
	source := nexusSource{client: server.Client(), base: server.URL, user: "admin", password: "secret", kind: "pulp"}
	repo := pulpRepository{Name: "debs", Href: "/pulp/api/v3/repositories/deb/apt/r1/", LatestVersion: latest}
	got := func() string {
		t.Helper()
		assets, err := pulpDebAssets(context.Background(), source, "debs", repo)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, a := range assets {
			b.WriteString(a.Path + " <- " + a.Download + "\n")
		}
		return b.String()
	}
	// A simple publication serves every package under pool/all/.
	if want := "pool/base/2:2.1-3/amd64/base.deb <- pool/all/b/base/base_2:2.1-3_amd64.deb\npool/hello/1.0-1/all/hello.deb <- pool/all/h/hello/hello_1.0-1_all.deb\n"; got() != want {
		t.Fatal(got())
	}
	// A structured one serves each under its release component's pool, the
	// first by name when it has several.
	f.publication["simple"], f.publication["structured"] = false, true
	if want := "pool/base/2:2.1-3/amd64/base.deb <- pool/contrib/b/base/base_2:2.1-3_amd64.deb\npool/hello/1.0-1/all/hello.deb <- pool/main/h/hello/hello_1.0-1_all.deb\n"; got() != want {
		t.Fatal(got())
	}
	refused := func(why string, change func(), restore func()) {
		t.Helper()
		change()
		defer restore()
		if _, err := pulpDebAssets(context.Background(), source, "debs", repo); err == nil {
			t.Fatal("accepted", why)
		}
	}
	refused("a package in no release component", func() { f.members = f.members[1:] }, func() {
		f.members = append([]map[string]any{{"package": "/k/1/", "release_component": "/rc/main/"}}, f.members...)
	})
	refused("a publication of an older version", func() { f.publication["repository_version"] = "/pulp/api/v3/repositories/deb/apt/r1/versions/1/" },
		func() { f.publication["repository_version"] = latest })
	refused("a publication neither simple nor structured", func() { f.publication["structured"] = false }, func() { f.publication["structured"] = true })
	for _, bad := range []map[string]any{pkg("/k/3/", "evil/name", "1.0", "all"), pkg("/k/3/", "evil", "1.0", "a/b"), pkg("/k/1/", "hello", "1.0-1", "all")} {
		refused("an unusable or repeated package", func() {
			f.packages = append(f.packages, bad)
			f.members = append(f.members, map[string]any{"package": "/k/3/", "release_component": "/rc/main/"})
		},
			func() { f.packages, f.members = f.packages[:2], f.members[:3] })
	}
	escape := pkg("/k/1/", "hello", "1.0-1", "all")
	escape["relative_path"] = "pool/../../etc/passwd"
	refused("a relative path outside the pool", func() { f.packages[0] = escape }, func() { f.packages[0] = pkg("/k/1/", "hello", "1.0-1", "all") })
}
