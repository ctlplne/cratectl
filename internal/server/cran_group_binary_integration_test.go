//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/cran"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A mixed group serves the application from its first hosted owner and
// imports a dependency from a source mirror. The lower member's Windows
// build cannot fill a gap in the owner's channels, even during retirement.
func TestCRANMixedGroupPinsSourceAndBinaryOwnersWithStockR(t *testing.T) {
	const tenant, first, lower, mirror, group = "cran-group-journey", "preferred", "lower", "mirror", "combined"
	const app, version = "CratectlReplica", "2.0.0"
	const dep = "Cratectl.ReplicaData"
	const base = "/cratectl-origin/"
	rHome := stockRHome(t)
	series := stockRSeries(t, rHome)
	f := newReclaimProcesses(t, tenant)
	daemon := f.serveTLS("mixed-cran")
	dependency := cran.Coordinate{Name: dep, Version: "2.2-0"}
	archive := cranSourceFixture(t, dep, dependency.Version, "", "From the mirror.\n")
	md := crypt.CompatibilityHash("md5")
	_, _ = md.Write(archive)
	catalog := "Package: " + dep + "\nVersion: " + dependency.Version + "\nLicense: MIT\nMD5sum: " + hex.EncodeToString(md.Sum(nil)) + "\nSHA256sum: " + crypt.Digest(archive) + "\n"
	var unexpected, fetches atomic.Int64
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Method != "GET" {
			unexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Cache-Control", "max-age=180")
		switch r.URL.Path {
		case base + cran.SourceDirectory + "PACKAGES":
			_, _ = w.Write([]byte(catalog))
		case base + dependency.Path():
			fetches.Add(1)
			_, _ = w.Write(archive)
		default:
			unexpected.Add(1)
			w.WriteHeader(404)
		}
	})}}
	origin.Start()
	defer origin.Close()
	create := func(r store.Repository) {
		t.Helper()
		r.Format, r.Access = "cran", "tenant"
		if code, raw := f.request("POST", "/api/v1/repositories", "create-"+r.Name, r); code != 0 {
			t.Fatal(r.Name, string(raw))
		}
	}
	for _, name := range []string{first, lower} {
		create(store.Repository{Name: name, Mode: "hosted"})
	}
	config := upstream.Config{URL: origin.URL + base, Networks: []string{"::1/128"}}
	create(store.Repository{Name: mirror, Mode: "proxy", Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 180, NegativeSeconds: 20}}})
	members := []string{mirror, first, lower}
	create(store.Repository{Name: group, Mode: "group", Settings: store.RepositorySettings{Members: members}})
	create(store.Repository{Name: "explicit", Mode: "group", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{app + "/": lower}}})
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), f.database.OwnerDSN, tenant, "consumer", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	token, driver := filepath.Join(f.private, "reader.token"), filepath.Join(f.private, "client.R")
	if err := os.WriteFile(token, []byte(reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(driver, []byte(cranReplicationClient), 0600); err != nil {
		t.Fatal(err)
	}
	call := func(repo, method, path string, data []byte, want int) []byte {
		t.Helper()
		code, raw := f.hosted(method, "/cran/"+repo+"/"+path, data)
		if code != want {
			t.Fatalf("%s %s/%s returned %d, expected %d", method, repo, path, code, want)
		}
		return raw
	}
	const stem = app + "_" + version
	const source = cran.SourceDirectory + stem + ".tar.gz"
	macDir := "bin/macosx/sonoma-arm64/contrib/" + series + "/"
	winDir := "bin/windows/contrib/" + series + "/"
	mac, win := macDir+stem+".tgz", winDir+stem+".zip"
	src := cranSource(t, app, version, dep+" (>= 2.2-0)", "Owned source.\n")
	darwin := cranBinaryPackageFixture(t, app, version, "R "+series+".0; aarch64-apple-darwin23; 2026-11-19; unix", "Owned macOS.\n", false)
	windows := func(payload string) []byte {
		return cranBinaryPackageFixture(t, app, version, "R "+series+".0; ; 2026-11-19; windows", payload, true)
	}
	preferred, other := windows("Preferred Windows.\n"), windows("Other Windows.\n")
	pin := func(data []byte) string {
		return winDir + cran.DigestDirectory + crypt.Digest(data) + "/" + filepath.Base(win)
	}
	index := func(repo string) string { return string(call(repo, "GET", winDir+"PACKAGES", nil, 200)) }
	call(lower, "PUT", win, other, 201)
	if !strings.Contains(index(group), "Path: sha256/"+crypt.Digest(other)+"\n") {
		t.Fatal("missing first binary owner")
	}
	if !bytes.Equal(call(group, "GET", pin(other), nil, 200), other) {
		t.Fatal("wrong lower bytes")
	}
	call(first, "PUT", source, src, 201)
	if index(group) != "" {
		t.Fatal("mixed a lower binary with the preferred source")
	}
	call(group, "GET", pin(other), nil, 404)
	if !bytes.Equal(call("explicit", "GET", pin(other), nil, 200), other) {
		t.Fatal("explicit owner did not override member order")
	}
	call(first, "PUT", mac, darwin, 201)
	call(first, "PUT", win, preferred, 201)
	current := index(group)
	if !strings.Contains(current, "Path: sha256/"+crypt.Digest(preferred)+"\n") || !strings.Contains(current, "Built: R "+series+".0;") || strings.Contains(current, crypt.Digest(other)) {
		t.Fatal("wrong group index", current)
	}
	call(group, "GET", pin(other), nil, 409)
	call(group, "GET", win, nil, 404)
	call(group, "GET", strings.Replace(pin(preferred), winDir, macDir, 1), nil, 404)
	call(group, "GET", strings.Replace(pin(preferred), crypt.Digest(preferred), "bad", 1), nil, 404)
	call(group, "HEAD", pin(preferred), nil, 200)
	call(group, "PUT", win, preferred, 405)
	download := func() {
		t.Helper()
		dir := t.TempDir()
		out, err := runCRANDownload(t, rHome, t.TempDir(), dir, driver, f.ca, f.url()+"/cran/"+group, token)
		if err != nil || !strings.Contains(out, "cratectl-downloaded") {
			t.Fatal("mixed group download", err, strings.ReplaceAll(out, reader, "[redacted]"))
		}
		for local, b := range map[string][]byte{filepath.Base(source): src, filepath.Base(dependency.Path()): archive, "mac.binary.sonoma-arm64/" + filepath.Base(mac): darwin, "win.binary/" + filepath.Base(win): preferred} {
			if !bytes.Equal(mustRead(t, filepath.Join(dir, local)), b) {
				t.Fatal("wrong archive", local)
			}
		}
	}
	download()
	const endpoint = "/api/v1/repositories/" + first
	digest := crypt.Digest(preferred)
	decide := func(decision string) {
		t.Helper()
		if code, raw := f.request("PUT", endpoint+"/decisions", "win-"+decision, map[string]string{"path": win, "digest": digest, "decision": decision}); code != 0 {
			t.Fatal("review", string(raw))
		}
	}
	decide("denied")
	if index(group) != "" {
		t.Fatal("denied owner fell back to another member")
	}
	call(group, "GET", pin(preferred), nil, 403)
	decide("allowed")
	const lifecycle = endpoint + "/artifacts/lifecycle"
	code, raw := f.request("GET", lifecycle+"?path="+url.QueryEscape(win), "", nil)
	var state store.ArtifactState
	if code != 0 || json.Unmarshal(raw, &state) != nil || state.Deleted {
		t.Fatal("current state", string(raw))
	}
	req := store.ArtifactStateRequest{Path: win, Digest: digest, Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire one Windows build"}
	if code, raw = f.request("PUT", lifecycle, "retire-windows", req); code != 0 {
		t.Fatal("retire", string(raw))
	}
	if index(group) != "" {
		t.Fatal("retired owner fell back to another member")
	}
	call(group, "GET", pin(preferred), nil, 404)
	call(group, "GET", pin(other), nil, 404)
	restoreThroughProcesses(f, first, store.RetentionItem{Path: win, Digest: digest})
	stopProcess(t, daemon)
	f.serveTLS("mixed-cran-restored")
	if index(group) != current {
		t.Fatal("restored group index changed")
	}
	download()
	// A hosted member with only a binary now reserves the dependency
	// against a mirror, including its previously cached source locator.
	localDep := cranBinaryPackageFixture(t, dep, dependency.Version, "R "+series+".0; ; 2026-11-19; windows", "Hosted dependency.\n", true)
	call(first, "PUT", winDir+dep+"_"+dependency.Version+".zip", localDep, 201)
	if sourceIndex := call(group, "GET", cran.SourceDirectory+"PACKAGES", nil, 200); bytes.Contains(sourceIndex, []byte("Package: "+dep+"\n")) {
		t.Fatal("mirror listed a package held by a hosted binary")
	}
	call(group, "GET", cran.PinnedSourcePath(dependency, crypt.Digest(archive)), nil, 404)
	if unexpected.Load() != 0 || fetches.Load() != 1 {
		t.Fatal("origin requests", unexpected.Load(), fetches.Load())
	}
}
