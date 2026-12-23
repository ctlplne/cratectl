//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// ruleOrigin is two sources, /one/ and /two/, on one listener. It counts the
// requests per path, and a source can be down.
type ruleOrigin struct {
	sync.Mutex
	files map[string]string
	hits  map[string]int
	down  map[string]bool
}

func (o *ruleOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.Lock()
	defer o.Unlock()
	o.hits[r.URL.Path]++
	body, ok := o.files[r.URL.Path]
	switch {
	case o.down[r.URL.Path[:5]]:
		w.WriteHeader(503)
	case !ok:
		w.WriteHeader(404)
	default:
		w.Write([]byte(body))
	}
}

func (o *ruleOrigin) set(change func()) {
	o.Lock()
	defer o.Unlock()
	change()
}

func (o *ruleOrigin) asked(path string) int {
	o.Lock()
	defer o.Unlock()
	return o.hits[path]
}

// The rules that decide which source answers, with stock curl against a real
// cratectld process that is killed and restarted twice. A remembered 404
// stays remembered, only for its own tenant and time, and an outage is never
// remembered as one. Stale bytes need a window, an outage and permission. A
// group asks its members in order and stops at one that fails, and a reserved
// name never leaves for another member.
func TestSourceRulesHoldAcrossOutagesAndDaemonRestarts(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant, neighbor = "source-rules", "source-neighbor"
	f := newReclaimProcesses(t, tenant)
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	origin := &ruleOrigin{files: map[string]string{"/one/tool.txt": "one", "/two/tool.txt": "two", "/one/first.txt": "first", "/one/second.txt": "second",
		"/one/acme/kit.txt": "squatter", "/two/acme/kit.txt": "squatter", "/two/only-two.txt": "two"}, hits: map[string]int{}, down: map[string]bool{}}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: origin}}
	server.Start()
	t.Cleanup(server.Close)
	serve := f.serve("cratectld-rules")
	restart := func(label string) {
		t.Helper()
		_ = serve.Process.Kill()
		_ = serve.Wait()
		serve = f.serve(label)
	}

	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), f.database.OwnerDSN, neighbor, "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	reader := processReader(t, f, tenant, "rules-reader")
	get := func(token, path string, headers ...string) (int, string, string) {
		t.Helper()
		config := filepath.Join(t.TempDir(), "curl.conf")
		if err := os.WriteFile(config, []byte("header = \"Authorization: Bearer "+token+"\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--max-time", "20", "--config", config, "--write-out", "\n%{http_code} %header{x-cratectl-cache}"}
		for _, h := range headers {
			args = append(args, "--header", h)
		}
		cmd := exec.Command(curl, append(args, f.url()+"/r/"+path)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal("curl", path, err)
		}
		at := bytes.LastIndexByte(out, '\n')
		var code int
		var cache string
		fmt.Sscan(string(out[at+1:]), &code, &cache)
		return code, string(out[:at]), cache
	}
	serves := func(why, path, want string) {
		t.Helper()
		if code, body, _ := get(reader, path); code != 200 || body != want {
			t.Fatal(why, path, code, body)
		}
	}
	refuses := func(why, path string, want ...int) {
		t.Helper()
		code, body, _ := get(reader, path)
		for _, c := range want {
			if code == c {
				return
			}
		}
		t.Fatal(why, path, code, body)
	}
	changes := 0
	manage := func(method, path string, payload any) []byte {
		t.Helper()
		changes++
		code, out := f.request(method, path, fmt.Sprintf("source-rules-%d", changes), payload)
		if code != 0 {
			t.Fatal(method, path, string(out))
		}
		return out
	}
	proxy := func(name, source string, cache store.CacheSettings) store.Repository {
		return store.Repository{Name: name, Format: "generic", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Cache: cache,
			Upstream: &upstream.Config{URL: server.URL + "/" + source + "/", Networks: []string{"::1/128"}}}}
	}
	group := store.RepositorySettings{Members: []string{"one", "own", "two"}, NamespaceOwners: map[string]string{"acme/": "own"}}
	lasting := store.CacheSettings{FreshSeconds: 600, NegativeSeconds: 600}
	repositories := []store.Repository{
		{Name: "own", Format: "generic", Mode: "hosted", Access: "tenant"},
		proxy("one", "one", lasting), proxy("two", "two", lasting),
		proxy("brief", "one", store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1}),
		proxy("stale", "one", store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}),
		proxy("window", "one", store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 6}),
		{Name: "all", Format: "generic", Mode: "group", Access: "tenant", Settings: group},
	}
	for _, repo := range repositories {
		manage("POST", "/api/v1/repositories", repo)
	}

	// A 404 is remembered; another tenant's proxy of the same source asks
	// for itself.
	refuses("absent", "two/late.txt", 404)
	refuses("absent again", "two/late.txt", 404)
	if n := origin.asked("/two/late.txt"); n != 1 {
		t.Fatal("a remembered 404 asked the origin", n)
	}
	origin.set(func() { origin.files["/two/late.txt"] = "late"; origin.files["/one/late.txt"] = "late" })
	raw, _ := json.Marshal(proxy("two", "two", lasting))
	body := filepath.Join(f.private, "neighbor.json")
	if err := os.WriteFile(body, raw, 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(f.private, "neighbor.conf")
	if err := os.WriteFile(config, []byte("header = \"Authorization: Bearer "+other+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--config", config, "--header", "Idempotency-Key: neighbor-proxy", "--data-binary", "@"+body, f.url()+"/api/v1/repositories").CombinedOutput(); err != nil {
		t.Fatal("the neighbor's proxy", err, string(out))
	}
	if code, got, _ := get(other, "two/late.txt"); code != 200 || got != "late" {
		t.Fatal("another tenant inherited a remembered 404", code)
	}

	// Members answer in order; a reserved name goes only to its owner, also
	// while the owner has nothing.
	serves("the first member", "all/tool.txt", "one")
	serves("a later member after a 404", "all/only-two.txt", "two")
	refuses("a reserved name nobody published", "all/acme/kit.txt", 404)
	kit := filepath.Join(f.private, "kit.txt")
	if err := os.WriteFile(kit, []byte("ours"), 0600); err != nil {
		t.Fatal(err)
	}
	upload := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@-", "--upload-file", kit, f.url()+"/r/own/acme/kit.txt")
	upload.Stdin = strings.NewReader("Authorization: Bearer " + f.admin + "\n")
	if out, err := upload.CombinedOutput(); err != nil {
		t.Fatal("publish", err, string(out))
	}
	serves("the owner", "all/acme/kit.txt", "ours")

	for _, path := range []string{"brief/first.txt", "stale/first.txt", "window/first.txt"} {
		serves("filled", path, "first")
	}
	serves("filled", "stale/second.txt", "second")
	refuses("a short 404", "brief/late-brief.txt", 404)
	origin.set(func() { origin.files["/one/late-brief.txt"] = "late" })
	time.Sleep(1500 * time.Millisecond)
	serves("once the short 404 lapsed", "brief/late-brief.txt", "late")

	// The first source goes down and the daemon is killed.
	origin.set(func() { origin.down["/one/"] = true })
	time.Sleep(1500 * time.Millisecond)
	restart("cratectld-rules-outage")
	asked := origin.asked("/two/late.txt")
	refuses("a 404 remembered over the restart", "two/late.txt", 404)
	if n := origin.asked("/two/late.txt"); n != asked {
		t.Fatal("the restart forgot a 404", n, asked)
	}
	for _, path := range []string{"stale/first.txt", "window/first.txt"} {
		if code, got, cache := get(reader, path); code != 200 || got != "first" || cache != "stale" {
			t.Fatal("stale bytes in their window", path, code, got, cache)
		}
	}
	refuses("no stale window", "brief/first.txt", 502, 503, 504)
	refuses("never fetched", "stale/never.txt", 502, 503, 504)
	serves("fresh bytes of a source that is down", "all/tool.txt", "one")
	refuses("a failing member hid what a later one has", "all/unseen.txt", 502, 503, 504)
	origin.set(func() { origin.files["/two/unseen.txt"] = "two" })
	refuses("a failing member was passed over", "all/unseen.txt", 502, 503, 504)
	if n := origin.asked("/two/unseen.txt"); n != 0 {
		t.Fatal("the group went past a failing member", n)
	}
	serves("the owner during the outage", "all/acme/kit.txt", "ours")

	// A denial beats the stale window, also after another restart.
	manage("PUT", "/api/v1/repositories/stale/decisions", map[string]string{"path": "second.txt", "digest": crypt.Digest([]byte("second")), "decision": "denied"})
	refuses("a denied stale file", "stale/second.txt", 403)
	restart("cratectld-rules-denied")
	refuses("a denied stale file after a restart", "stale/second.txt", 403)
	time.Sleep(6 * time.Second)
	refuses("after the stale window", "window/first.txt", 502, 503, 504)

	// The outage was not remembered as a 404.
	origin.set(func() { origin.down["/one/"] = false; origin.files["/one/never.txt"] = "now" })
	for path, want := range map[string]string{"stale/never.txt": "now", "window/first.txt": "first"} {
		// A failed attempt holds off the next one for two seconds.
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(250 * time.Millisecond) {
			if code, got, _ := get(reader, path); code == 200 && got == want {
				break
			} else if code == 404 || time.Now().After(deadline) {
				t.Fatal("after the source returned", path, code, got)
			}
		}
	}

	// The member order changes while readers read. Every answer comes from
	// one of the two sources, and after the change only from the new first.
	stop, readers := make(chan struct{}), sync.WaitGroup{}
	var wrong sync.Map
	for n := range 4 {
		readers.Go(func() {
			client := f.client(10 * time.Second)
			for {
				select {
				case <-stop:
					return
				default:
				}
				request, _ := http.NewRequest("GET", f.url()+"/r/all/tool.txt", nil)
				request.Header.Set("Authorization", "Bearer "+reader)
				response, err := client.Do(request)
				if err != nil {
					wrong.Store(n, err.Error())
					return
				}
				var got bytes.Buffer
				got.ReadFrom(response.Body)
				response.Body.Close()
				if response.StatusCode != 200 && response.StatusCode != 503 || response.StatusCode == 200 && got.String() != "one" && got.String() != "two" {
					wrong.Store(n, fmt.Sprint(response.StatusCode, got.String()))
				}
			}
		})
	}
	group.Members = []string{"two", "own", "one"}
	manage("PUT", "/api/v1/repositories/all/configuration", map[string]any{"expected_revision": 0, "settings": group, "reason": "Prefer the second source", "dry_run": false})
	for range 10 {
		serves("the new first member", "all/tool.txt", "two")
	}
	close(stop)
	readers.Wait()
	wrong.Range(func(n, what any) bool { t.Error("reader", n, what); return true })

	for _, path := range []string{"/one/acme/kit.txt", "/two/acme/kit.txt"} {
		if n := origin.asked(path); n != 0 {
			t.Fatal("a reserved name reached another source", path, n)
		}
	}
	// A reader without a grant on a consulted member gets nothing past it.
	manage("POST", "/api/v1/repositories", store.Repository{Name: "closed", Format: "generic", Mode: "hosted", Access: "restricted"})
	manage("POST", "/api/v1/repositories", store.Repository{Name: "guarded", Format: "generic", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"closed", "two"}}})
	refuses("past a member the reader may not read", "guarded/tool.txt", 403, 404)
	manage("PUT", "/api/v1/repositories/closed/grants", map[string]any{"actor": "rules-reader", "read": true, "write": false})
	serves("with the grant", "guarded/tool.txt", "two")
	manage("PUT", "/api/v1/repositories/closed/grants", map[string]any{"actor": "rules-reader", "read": false, "write": false})
	refuses("after the grant was revoked", "guarded/tool.txt", 403, 404)
}
