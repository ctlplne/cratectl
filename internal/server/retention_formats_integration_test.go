//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Retention retires a CRAN version's source package and its binaries
// together (ADR 0155): the newest version stays in every channel's index,
// the retired version's files are not served, and restoring them serves the
// exact bytes again.
func TestRetentionRetiresCRANSourceAndBinariesTogether(t *testing.T) {
	s, d, owner, admin := schemaServer(t)
	const repo = "cran-retained"
	const route = "/cran/" + repo + "/"
	const mac = "bin/macosx/sonoma-arm64/contrib/4.6/"
	const built = "R 4.6.2; aarch64-apple-darwin23; 2026-11-19; unix"
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "cran"})
	call := func(method, path string, body []byte) (int, []byte) {
		t.Helper()
		w := nugetHTTP(t, s, owner, method, route+path, body, "")
		return w.Code, w.Body.Bytes()
	}
	files := map[string][]byte{}
	for _, version := range []string{"1.0-1", "1.1-1", "2.0-1"} {
		app := "CratectlBinary_" + version
		files["src/contrib/"+app+".tar.gz"] = cranSourceFixture(t, "CratectlBinary", version, "Description: retained source\n", "source "+version)
		files[mac+app+".tgz"] = cranBinaryVersionFixture(t, version, built, "binary "+version, false)
		for _, path := range []string{"src/contrib/" + app + ".tar.gz", mac + app + ".tgz"} {
			if code, body := call("PUT", path, files[path]); code != 201 {
				t.Fatal("publish", path, code, string(body))
			}
		}
	}
	items, progress := retainNewest(t, s, d.OwnerDSN, owner, admin, repo, 1)
	for path := range files {
		want := "eligible"
		if strings.Contains(path, "_2.0-1.") {
			want = "newest"
		}
		if items[path].Status != want {
			t.Fatal("CRAN retention plan", path, items)
		}
	}
	if progress["retired"] != int64(4) {
		t.Fatal("CRAN retention", progress)
	}
	for _, directory := range []string{"src/contrib/", mac} {
		if code, body := call("GET", directory+"PACKAGES", nil); code != 200 || !bytes.Contains(body, []byte("Version: 2.0-1")) || bytes.Contains(body, []byte("Version: 1.")) {
			t.Fatal("index after retention", directory, code, string(body))
		}
	}
	for path := range files {
		code, body := call("GET", path, nil)
		if retained := strings.Contains(path, "_2.0-1."); retained != (code == 200) || retained && !bytes.Equal(body, files[path]) {
			t.Fatal("served after retention", path, code)
		}
	}
	for _, path := range []string{"src/contrib/CratectlBinary_1.1-1.tar.gz", mac + "CratectlBinary_1.1-1.tgz"} {
		restoreRetired(t, s, owner, repo, items[path])
		if code, body := call("GET", path, nil); code != 200 || !bytes.Equal(body, files[path]) {
			t.Fatal("restored file", path, code)
		}
	}

	// An approved schedule retires superseded versions whole: once 3.0-1 is
	// published, its run retires the files of 2.0-1 and the restored 1.1-1.
	newest := map[string][]byte{"src/contrib/CratectlBinary_3.0-1.tar.gz": cranSourceFixture(t, "CratectlBinary", "3.0-1", "Description: retained source\n", "source 3.0-1"),
		mac + "CratectlBinary_3.0-1.tgz": cranBinaryVersionFixture(t, "3.0-1", built, "binary 3.0-1", false)}
	for path, data := range newest {
		if code, body := call("PUT", path, data); code != 201 {
			t.Fatal("publish", path, code, string(body))
		}
	}
	if detail := retainOnSchedule(t, s, d.OwnerDSN, owner, admin, repo, 1); detail["retired"] != int64(4) {
		t.Fatal("scheduled CRAN retention", detail)
	}
	for path, data := range newest {
		if code, body := call("GET", path, nil); code != 200 || !bytes.Equal(body, data) {
			t.Fatal("newest file after scheduled retention", path, code)
		}
	}
	for path := range files {
		if code, _ := call("GET", path, nil); code == 200 {
			t.Fatal("served a file the schedule retired", path)
		}
	}
}

// Retention keeps each NuGet package's newest version (ADR 0155): the
// flat container lists only kept versions until a retired one is restored.
func TestRetentionRetiresOlderNuGetVersions(t *testing.T) {
	s, d, owner, admin := schemaServer(t)
	s.PublicURL = "https://localhost:38443"
	const repo = "nuget-retained"
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "nuget"})
	packages := map[string][]byte{}
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		data, _ := nugetNupkgFixture(t, "Owned.Kept", version)
		body, contentType := nugetMultipart(t, data, 2)
		if w := nugetHTTP(t, s, owner, "PUT", "/nuget/"+repo+"/api/v2/package", body, contentType); w.Code != 201 {
			t.Fatal("push", version, w.Code, w.Body.String())
		}
		packages[version] = data
	}
	versions := func() string {
		t.Helper()
		w := nugetHTTP(t, s, owner, "GET", "/nuget/"+repo+"/flat/owned.kept/index.json", nil, "")
		var index struct{ Versions []string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &index) != nil {
			t.Fatal("version index", w.Code, w.Body.String())
		}
		return strings.Join(index.Versions, ",")
	}
	items, progress := retainNewest(t, s, d.OwnerDSN, owner, admin, repo, 1)
	for version, status := range map[string]string{"1.0.0": "eligible", "1.1.0": "eligible", "2.0.0": "newest"} {
		if items[store.NuGetPath("owned.kept", version)].Status != status {
			t.Fatal("NuGet retention plan", version, items)
		}
	}
	if progress["retired"] != int64(2) {
		t.Fatal("NuGet retention", progress)
	}
	if got := versions(); got != "2.0.0" {
		t.Fatal("versions after retention", got)
	}
	nupkg := func(version string) (int, []byte) {
		w := nugetHTTP(t, s, owner, "GET", "/nuget/"+repo+"/flat/owned.kept/"+version+"/owned.kept."+version+".nupkg", nil, "")
		return w.Code, w.Body.Bytes()
	}
	if code, _ := nupkg("1.1.0"); code == 200 {
		t.Fatal("served a retired package")
	}
	restoreRetired(t, s, owner, repo, items[store.NuGetPath("owned.kept", "1.1.0")])
	if got := versions(); got != "1.1.0,2.0.0" {
		t.Fatal("versions after restore", got)
	}
	if code, body := nupkg("1.1.0"); code != 200 || !bytes.Equal(body, packages["1.1.0"]) {
		t.Fatal("restored package", code)
	}
}
