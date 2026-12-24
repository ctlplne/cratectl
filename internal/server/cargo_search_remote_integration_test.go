//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

// Stock cargo searches through real daemon processes. A proxy with a search
// address finds crates that nobody has fetched, asks its source for nothing
// else and passes no credential of the caller on. It hides what is denied,
// waits for review, is wholly yanked or could not be asked for. A group
// describes each crate by the member that a download would use. A proxy
// without the address asks its source nothing, and a source that is down is an
// error, not an empty answer.
func TestCargoSearchThroughProxiesAndGroupsWithStockCargo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin/cargo")
	if _, err := os.Stat(tool); err != nil {
		if tool, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
	}
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	var lock sync.Mutex
	asked, down, leaked := []string{}, false, false
	bodies := map[string][]byte{}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		asked, leaked = append(asked, r.URL.RequestURI()), leaked || r.Header.Get("Authorization") != ""
		broken := down
		lock.Unlock()
		body, ok := bodies[r.URL.Path]
		if broken || !ok {
			w.WriteHeader(map[bool]int{true: 503, false: 404}[broken])
			return
		}
		_, _ = w.Write(body)
	})}}
	defer origin.Close()
	requests := func() []string {
		lock.Lock()
		defer lock.Unlock()
		out := asked
		asked = nil
		return out
	}

	f := newReclaimProcesses(t, "cargo-search-remote")
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		index, _ := json.Marshal("sparse+" + f.url() + "/cargo/" + repo + "/index/")
		lifecycleFile(t, home, "config.toml", []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"))
		env := []string{"HOME=" + home, "CARGO_HOME=" + home, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token, "CARGO_HTTP_CAINFO=" + f.ca, "CARGO_TERM_COLOR=never", "CARGO_NET_RETRY=0", "CARGO_TARGET_DIR=" + filepath.Join(dir, "target")}
		rustup := os.Getenv("RUSTUP_HOME")
		if user, err := os.UserHomeDir(); rustup == "" && err == nil {
			rustup = filepath.Join(user, ".rustup")
		}
		if _, err := os.Stat(rustup); err == nil {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		return lifecycleClient(t, dir, token, env, tool, args...)
	}
	crate := func(name, version, description, rest string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		lifecycleFile(t, dir, "Cargo.toml", []byte("[package]\nname = \""+name+"\"\nversion = \""+version+"\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \""+description+"\"\n"+rest))
		lifecycleFile(t, filepath.Join(dir, "src"), "lib.rs", []byte("// "+name+"\n"))
		return dir
	}
	// The source's crates are packed by stock cargo.
	type release struct {
		version string
		yanked  bool
	}
	packed := map[string][]byte{}
	for name, releases := range map[string][]release{"words": {{"1.0.0", false}, {"1.1.0", false}, {"1.2.0", true}}, "words-evil": {{"2.0.0", false}}} {
		var index []byte
		for _, r := range releases {
			dir := crate(name, r.version, "From the archive", "")
			if out, err := run(f.admin, "none", dir, "package", "--allow-dirty", "--no-verify"); err != nil {
				t.Fatal("cargo package", err, out)
			}
			data := mustRead(t, filepath.Join(dir, "target", "package", name+"-"+r.version+".crate"))
			packed[name+"-"+r.version], bodies["/crates/"+name+"/"+r.version+"/download"] = data, data
			row, _ := json.Marshal(map[string]any{"name": name, "vers": r.version, "deps": []any{}, "cksum": crypt.Digest(data), "features": map[string]any{}, "yanked": r.yanked})
			index = append(append(index, row...), '\n')
		}
		bodies["/index/"+name[:2]+"/"+name[2:4]+"/"+name] = index
	}
	found := []any{}
	for _, c := range [][3]string{{"words", "1.1.0", "Remote words"}, {"greeter", "99.0.0", "A stranger's greeter"}, {"words-evil", "2.0.0", "Evil words"}, {"words.odd", "1.0.0", "No name of Cargo's"}, {"words-odd", "1.0", "No version of Cargo's"}} {
		found = append(found, map[string]any{"name": c[0], "max_version": c[1], "description": c[2], "yanked": false})
	}
	found = append(found, map[string]any{"name": "words-gone", "max_version": "0.0.0", "description": nil, "yanked": true})
	bodies["/api/v1/crates"], _ = json.Marshal(map[string]any{"crates": found, "meta": map[string]any{"total": 6, "next_page": nil}})
	origin.Start()
	bodies["/index/config.json"], _ = json.Marshal(map[string]string{"dl": origin.URL + "/crates", "api": origin.URL})

	serve := f.serveTLS("cratectld-cargo-search")
	source := func(path string) upstream.Config {
		return upstream.Config{URL: origin.URL + path, Networks: []string{"::1/128"}}
	}
	index, api := source("/index/"), source("/")
	quiet := store.RepositorySettings{Upstream: &index, DownloadSources: []upstream.Config{source("/crates/")}, Cache: store.CacheSettings{FreshSeconds: 3600}}
	searching := quiet
	searching.CargoSearch = &api
	for _, repo := range []store.Repository{{Name: "own", Mode: "hosted", Access: "restricted"}, {Name: "public", Mode: "proxy", Settings: searching}, {Name: "quiet", Mode: "proxy", Settings: quiet}, {Name: "reviewed", Mode: "proxy", RequireReview: true, Settings: searching},
		{Name: "own-first", Mode: "group", Settings: store.RepositorySettings{Members: []string{"own", "public"}}},
		{Name: "own-last", Mode: "group", Settings: store.RepositorySettings{Members: []string{"public", "own"}}},
		{Name: "behind-quiet", Mode: "group", Settings: store.RepositorySettings{Members: []string{"quiet", "public"}}}} {
		repo.Format = "cargo"
		if repo.Access == "" {
			repo.Access = "tenant"
		}
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	reader := grantActor(t, f.database.OwnerDSN, "cargo-search-remote", "search-reader", "reader")
	stranger := grantActor(t, f.database.OwnerDSN, "cargo-search-remote", "search-stranger", "reader")
	if code, out := f.request("PUT", "/api/v1/repositories/own/grants", "grant-reader", map[string]any{"actor": "search-reader", "read": true, "write": false}); code != 0 {
		t.Fatal("grant", string(out))
	}
	search := func(token, repo string) ([]string, string) {
		t.Helper()
		out, err := run(token, repo, t.TempDir(), "search", "words", "--registry", "cratectl", "--limit", "20")
		if err != nil {
			return nil, out
		}
		list := []string{}
		for line := range strings.Lines(out) {
			if name, rest, ok := strings.Cut(line, " = "); ok && !strings.Contains(name, " ") {
				list = append(list, name+" "+strings.Join(strings.Fields(rest), " "))
			}
		}
		return list, out
	}
	expect := func(stage, repo string, want ...string) {
		t.Helper()
		if got, out := search(reader, repo); got == nil || !slices.Equal(got, want) {
			t.Fatalf("%s: search through %s found %q, want %q\n%s", stage, repo, got, want, out)
		}
	}
	if out, err := run(f.admin, "own", crate("greeter", "1.0.0", "Our own words", ""), "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify"); err != nil {
		t.Fatal("publish", err, out)
	}
	requests()

	const words, evil, theirs, ours = `words "1.1.0" # Remote words`, `words-evil "2.0.0" # Evil words`, `greeter "99.0.0" # A stranger's greeter`, `greeter "1.0.0" # Our own words`
	expect("before any download", "public", words, theirs, evil)
	if got := requests(); !slices.Equal(got, []string{"/api/v1/crates?per_page=20&q=words"}) {
		t.Fatal("the source was asked for", got)
	}
	expect("without the address", "quiet")
	if got := requests(); len(got) != 0 {
		t.Fatal("a proxy without the address asked", got)
	}
	expect("where review is required", "reviewed")
	expect("a group that asks its own crates first", "own-first", words, ours, evil)
	expect("a group that asks the source first", "own-last", words, theirs, evil)
	expect("behind a proxy that may own the names", "behind-quiet")
	requests()
	if got, out := search(stranger, "own-first"); got == nil || len(got) != 0 || len(requests()) != 0 {
		t.Fatal("a caller without the hosted member found something through the group", got, out)
	}

	for name, version := range map[string]string{"words": "1.0.0", "words-evil": "2.0.0"} {
		app := crate("app", "0.1.0", "consumer", "[dependencies]\n"+name+" = { version = \"="+version+"\", registry = \"cratectl\" }\n")
		if out, err := run(reader, "public", app, "fetch"); err != nil {
			t.Fatal("fetch", name, err, out)
		}
	}
	// The index lists 1.1.0, whose archive is not here yet.
	expect("after downloads", "public", words, theirs, `words-evil "2.0.0" # From the archive`)
	decide := func(name, version, decision string) {
		t.Helper()
		path, err := store.CargoProxyPath(name, version)
		if err != nil {
			t.Fatal(err)
		}
		if code, raw := f.request("PUT", "/api/v1/repositories/public/decisions", decision+name+version, map[string]string{"path": path, "digest": crypt.Digest(packed[name+"-"+version]), "decision": decision}); code != 0 {
			t.Fatal(decision, name, version, string(raw))
		}
	}
	decide("words-evil", "2.0.0", "denied")
	expect("after a denial", "public", words, theirs)
	expect("a group after it", "own-first", words, ours)

	stopProcess(t, serve)
	lock.Lock()
	down = true
	lock.Unlock()
	f.serveTLS("cratectld-cargo-search-restarted")
	for _, repo := range []string{"public", "own-first"} {
		if got, out := search(reader, repo); got != nil {
			t.Fatal("a search answered without its source", repo, got, out)
		}
	}
	expect("a cached search while the source is down", "quiet")
	lock.Lock()
	down = false
	lock.Unlock()
	expect("after the source returned", "public", words, theirs)
	lock.Lock()
	defer lock.Unlock()
	if leaked {
		t.Fatal("the source received a credential")
	}
}
