//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock npm searches through real daemon processes. A proxy that passes
// searches on finds packages that nobody has fetched, asks its source for
// nothing else, and hides what is denied, waits for review or no npm client
// could install. A group describes a private package by its own version and
// never by a stranger's of the same name. A proxy without the setting asks
// its source nothing, and a source that is down is an error, not an empty
// answer.
func TestNPMSearchThroughProxiesAndGroupsWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var lock sync.Mutex
	asked, down := []string{}, false
	bodies := map[string][]byte{}
	objects := []any{}
	for _, p := range [][3]string{{"words", "1.0.0", "Remote words"}, {"greeter", "99.0.0", "A stranger's greeter"}, {"words-evil", "2.0.0", "Evil words"}, {"JSONWords", "1.0.0", "A legacy name"}, {"words-odd", "1.0", "No version of npm's"}} {
		objects = append(objects, map[string]any{"package": map[string]any{"name": p[0], "version": p[1], "description": p[2], "date": "2026-12-01T00:00:00Z", "links": map[string]string{"npm": "https://example.test/"}}, "score": map[string]any{"final": 1}})
	}
	bodies["/-/v1/search"], _ = json.Marshal(map[string]any{"objects": objects, "total": 5, "time": "now"})
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		asked = append(asked, r.URL.RequestURI())
		broken := down
		lock.Unlock()
		body, ok := bodies[r.URL.Path]
		if broken || !ok {
			w.WriteHeader(map[bool]int{true: 503, false: 404}[broken])
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})}}
	origin.Start()
	defer origin.Close()
	requests := func() []string {
		lock.Lock()
		defer lock.Unlock()
		out := asked
		asked = nil
		return out
	}
	for name, version := range map[string]string{"words": "1.0.0", "words-evil": "2.0.0"} {
		tarball, file := npmTarball(t, name, version, "module.exports = 1\n"), "/"+name+"/-/"+name+"-"+version+".tgz"
		bodies[file] = tarball
		bodies["/"+name], _ = json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": version}, "versions": map[string]any{version: map[string]any{"name": name, "version": version, "description": "From the catalog",
			"dist": map[string]string{"tarball": origin.URL + file, "integrity": crypt.Integrity(tarball)}}}})
	}

	const tenant = "npm-search-remote"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-search")
	source := store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 3600}}
	searching := source
	searching.NPMSearch = true
	for _, repo := range []store.Repository{{Name: "own", Mode: "hosted", Access: "restricted"}, {Name: "public", Mode: "proxy", Settings: searching}, {Name: "quiet", Mode: "proxy", Settings: source}, {Name: "reviewed", Mode: "proxy", RequireReview: true, Settings: searching},
		{Name: "all", Mode: "group", Settings: store.RepositorySettings{Members: []string{"public", "own"}, ProtectHostedNames: true}}} {
		repo.Format = "npm"
		if repo.Access == "" {
			repo.Access = "tenant"
		}
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	reader := grantActor(t, f.database.OwnerDSN, tenant, "search-reader", "reader")
	stranger := grantActor(t, f.database.OwnerDSN, tenant, "search-stranger", "reader")
	if code, out := f.request("PUT", "/api/v1/repositories/own/grants", "grant-reader", map[string]any{"actor": "search-reader", "read": true, "write": false}); code != 0 {
		t.Fatal("grant", string(out))
	}
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		home, address := t.TempDir(), f.url()+"/npm/"+repo+"/"
		config := lifecycleFile(t, home, "npmrc", []byte("registry="+address+"\n"+strings.TrimPrefix(address, "http:")+":_authToken="+token+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + home}, npm, append(args, "--userconfig", config, "--cache", filepath.Join(home, "cache"), "--ignore-scripts")...)
	}
	search := func(token, repo string) ([]string, string) {
		t.Helper()
		out, err := run(token, repo, f.private, "search", "words", "--json")
		if err != nil {
			return nil, out
		}
		var found []struct{ Name, Version, Description string }
		if json.Unmarshal([]byte(out), &found) != nil {
			t.Fatal("npm search", out)
		}
		list := []string{}
		for _, p := range found {
			list = append(list, fmt.Sprintf("%s@%s %s", p.Name, p.Version, p.Description))
		}
		return list, out
	}
	expect := func(stage, repo string, want ...string) {
		t.Helper()
		if got, out := search(reader, repo); got == nil || !slices.Equal(got, want) {
			t.Fatalf("%s: search through %s found %q, want %q\n%s", stage, repo, got, want, out)
		}
	}
	manifest := []byte(`{"name":"greeter","version":"1.0.0","description":"Our own words","main":"index.js"}`)
	package1 := t.TempDir()
	lifecycleFile(t, package1, "package.json", manifest)
	lifecycleFile(t, package1, "index.js", []byte("module.exports = 1\n"))
	if out, err := run(f.admin, "own", package1, "publish"); err != nil {
		t.Fatal("publish", err, out)
	}
	requests()

	const words, evil = "words@1.0.0 Remote words", "words-evil@2.0.0 Evil words"
	expect("before any download", "public", words, "greeter@99.0.0 A stranger's greeter", evil)
	if got := requests(); len(got) != 1 || !strings.HasPrefix(got[0], "/-/v1/search?") || !strings.Contains(got[0], "text=words") || strings.Contains(got[0], "quality") {
		t.Fatal("the source was asked for", got)
	}
	expect("without the setting", "quiet")
	if got := requests(); len(got) != 0 {
		t.Fatal("a proxy without the setting asked", got)
	}
	expect("where review is required", "reviewed")
	expect("through the group", "all", words, "greeter@1.0.0 Our own words", evil)
	if code, raw := f.hosted("GET", "/npm/all/-/v1/search?text=words&size=1&from=1", nil); code != 200 || !strings.Contains(string(raw), `"Our own words"`) || strings.Contains(string(raw), "Remote words") {
		t.Fatal("the group's second result", code, string(raw))
	}
	requests()
	if got, out := search(stranger, "all"); got == nil || len(got) != 0 || len(requests()) != 0 {
		t.Fatal("a caller without the hosted member found something through the group", got, out)
	}

	for _, name := range []string{"words", "words-evil"} {
		dir := t.TempDir()
		lifecycleFile(t, dir, "package.json", []byte(`{"name":"app","version":"1.0.0"}`))
		if out, err := run(reader, "public", dir, "install", name); err != nil {
			t.Fatal("install", name, err, out)
		}
	}
	var listed struct {
		Items []store.Artifact `json:"items"`
	}
	if code, raw := f.request("GET", "/api/v1/repositories/public/artifacts?limit=100", "", nil); code != 0 || json.Unmarshal(raw, &listed) != nil {
		t.Fatal("list", string(raw))
	}
	denied := false
	for _, a := range listed.Items {
		if a.Digest == crypt.Digest(bodies["/words-evil/-/words-evil-2.0.0.tgz"]) {
			if code, raw := f.request("PUT", "/api/v1/repositories/public/decisions", "deny-evil", map[string]string{"path": a.Path, "digest": a.Digest, "decision": "denied"}); code != 0 {
				t.Fatal("deny", string(raw))
			}
			denied = true
		}
	}
	if !denied {
		t.Fatal("the fetched package is not listed")
	}
	// The stored package describes itself.
	const described = "words@1.0.0 cratectl migration fixture"
	expect("after a download and a denial", "public", described, "greeter@99.0.0 A stranger's greeter")
	expect("the group after them", "all", described, "greeter@1.0.0 Our own words")

	stopProcess(t, serve)
	lock.Lock()
	down = true
	lock.Unlock()
	f.serve("cratectld-search-restarted")
	for _, repo := range []string{"public", "all"} {
		if got, out := search(reader, repo); got != nil {
			t.Fatal("a search answered without its source", repo, got, out)
		}
	}
	expect("a cached search while the source is down", "quiet")
	lock.Lock()
	down = false
	lock.Unlock()
	expect("after the source returned", "public", described, "greeter@99.0.0 A stranger's greeter")
}
