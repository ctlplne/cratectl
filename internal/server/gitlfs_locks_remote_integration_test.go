//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock git-lfs lists locks where it downloads and takes them where it
// pushes (ADR 0221). With lfs.url at a proxy, `git lfs locks` lists the
// remote's locks; at a group, the locks of the members the reader may
// read. Neither takes locks, a remote outage fails the listing rather than
// shortening it, and another tenant lists nothing.
func TestGitLFSLocksThroughProxyAndGroupWithStockGitLFS(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	locker, reader, narrow := provision(admin.Tenant, "lfs-locker", "writer"), provision(admin.Tenant, "lfs-lock-reader", "reader"), provision(admin.Tenant, "lfs-narrow-reader", "reader")
	originCredential, intruder := provision(admin.Tenant, "lfs-proxy-origin", "reader"), provision("lfs-lock-other", "intruder", "admin")

	// The remote is a hosted repository whose lock listing can fail or
	// vanish (answering 503 or 404) on demand.
	var remoteFault atomic.Int32
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := remoteFault.Load(); code != 0 && r.URL.Path == "/lfs/lock-origin/locks" {
			w.WriteHeader(int(code))
			return
		}
		s.ServeHTTP(w, r)
	})}}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	server.Start()
	defer server.Close()
	originURL := base + "/lfs/lock-origin/"
	s.UpstreamCredentials[admin.Tenant+"/lock-origin"] = UpstreamCredential{Value: originCredential, AllowedURL: originURL}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "lock-origin", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "lock-local", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "lock-remote", Format: store.GitLFSFormat, Mode: "proxy", Access: "restricted",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: s.PrivateUpstreamNetworks, CredentialRef: "lock-origin"},
				DownloadSources: []upstream.Config{{URL: base + "/lfs/_grant/", Networks: s.PrivateUpstreamNetworks}},
				Cache:           store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: "lock-all", Format: store.GitLFSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"lock-local", "lock-remote"}}})
	// The reader and the locker may read the restricted proxy; the narrow
	// reader may not.
	for _, actor := range []string{"lfs-lock-reader", "lfs-locker"} {
		if w := mavenHTTP(t, s, owner, "PUT", "/api/v1/repositories/lock-remote/grants", `{"actor": "`+actor+`", "read": true}`, "Content-Type", "application/json", "Idempotency-Key", actor+"-grant"); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"admin": owner, "locker": locker, "reader": reader, "narrow": narrow} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	work := filepath.Join(private, "work")
	run := func(actor, endpoint string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, append([]string{"-c", "lfs.url=" + base + "/lfs/" + endpoint}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, endpoint string, args ...string) string {
		t.Helper()
		out, err := run(actor, endpoint, args...)
		if err != nil {
			t.Fatal("git", actor, endpoint, args, err, out)
		}
		return out
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	must("admin", "lock-origin", "init", "--quiet")
	must("admin", "lock-origin", "lfs", "install", "--local")
	must("admin", "lock-origin", "lfs", "track", "*.bin")
	for _, name := range []string{"model.bin", "texture.bin", "art.bin", "new.bin"} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(strings.Repeat(name, 4096)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	must("admin", "lock-origin", "add", ".")
	must("admin", "lock-origin", "commit", "--quiet", "-m", "assets")

	// The locker locks model.bin and texture.bin at the remote; the
	// administrator locks art.bin in the group's hosted member.
	for _, name := range []string{"model.bin", "texture.bin"} {
		if out := must("locker", "lock-origin", "lfs", "lock", name); !strings.Contains(out, "Locked "+name) {
			t.Fatal("git lfs lock at the remote", out)
		}
	}
	if out := must("admin", "lock-local", "lfs", "lock", "art.bin"); !strings.Contains(out, "Locked art.bin") {
		t.Fatal("git lfs lock in the hosted member", out)
	}
	type listed struct {
		ID    string
		Path  string
		Owner struct{ Name string }
	}
	locks := func(actor, endpoint string, args ...string) []listed {
		t.Helper()
		out := must(actor, endpoint, append([]string{"lfs", "locks", "--json"}, args...)...)
		var got []listed
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal("git lfs locks --json", out, err)
		}
		return got
	}
	paths := func(got []listed) []string {
		out := []string{}
		for _, lock := range got {
			out = append(out, lock.Path+"@"+lock.Owner.Name)
		}
		slices.Sort(out)
		return out
	}
	want := func(what string, got []listed, expected ...string) {
		t.Helper()
		slices.Sort(expected)
		if expected == nil {
			expected = []string{}
		}
		if !slices.Equal(paths(got), expected) {
			t.Fatal(what, paths(got), "want", expected)
		}
	}

	// Through the proxy the reader lists the remote's locks, with their
	// owners, and filters them by path and ID.
	viaProxy := locks("reader", "lock-remote")
	want("proxy listing", viaProxy, "model.bin@lfs-locker", "texture.bin@lfs-locker")
	want("proxy listing by path", locks("reader", "lock-remote", "--path", "model.bin"), "model.bin@lfs-locker")
	want("proxy listing of a path the remote has not locked", locks("reader", "lock-remote", "--path", "art.bin"))
	// Through the group the reader lists both members' locks.
	viaGroup := locks("reader", "lock-all")
	want("group listing", viaGroup, "model.bin@lfs-locker", "texture.bin@lfs-locker", "art.bin@"+admin.Actor)
	art := ""
	for _, lock := range viaGroup {
		if lock.Path == "art.bin" {
			art = lock.ID
		}
	}
	want("group listing by ID", locks("reader", "lock-all", "--id", art), "art.bin@"+admin.Actor)

	// Both page: the proxy with the remote's cursor, the group by lock ID.
	for _, repo := range []string{"lock-remote", "lock-all"} {
		var pages []string
		cursor := ""
		for page := 0; page < 5; page++ {
			target := "/lfs/" + repo + "/locks?limit=1"
			if cursor != "" {
				target += "&cursor=" + cursor
			}
			w := mavenHTTP(t, s, reader, "GET", target, "", "Accept", gitLFSMedia)
			var body struct {
				Locks      []listed
				NextCursor string `json:"next_cursor"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Locks) != 1 {
				t.Fatal("paged listing", repo, w.Code, w.Body.String())
			}
			pages = append(pages, body.Locks[0].Path)
			if cursor = body.NextCursor; cursor == "" {
				break
			}
		}
		slices.Sort(pages)
		if expected := map[string][]string{"lock-remote": {"model.bin", "texture.bin"}, "lock-all": {"art.bin", "model.bin", "texture.bin"}}[repo]; !slices.Equal(pages, expected) {
			t.Fatal("pages", repo, pages)
		}
	}

	// A reader who may not read the proxy lists only the hosted member's
	// lock through the group, and nothing through the proxy.
	want("group listing without the proxy", locks("narrow", "lock-all"), "art.bin@"+admin.Actor)
	if out, err := run("narrow", "lock-remote", "lfs", "locks"); err == nil {
		t.Fatal("a reader without access listed the proxy's locks", out)
	} else {
		t.Log("the proxy refused a reader without access:", strings.TrimSpace(out))
	}

	// Locks are not taken through the proxy or the group.
	for _, endpoint := range []string{"lock-remote", "lock-all"} {
		if out, err := run("locker", endpoint, "lfs", "lock", "new.bin"); err == nil {
			t.Fatal("a lock was taken through", endpoint, out)
		} else {
			t.Log("no lock through", endpoint+":", strings.TrimSpace(out))
		}
	}
	if held, _, err := s.DB.GitLFSLocks(ctx, admin, "lock-origin", "new.bin", "", "", 10); err != nil || len(held) != 0 {
		t.Fatal("the remote holds a lock taken through the proxy", held, err)
	}

	// While the remote fails, both listings fail rather than list less.
	remoteFault.Store(http.StatusServiceUnavailable)
	for _, endpoint := range []string{"lock-remote", "lock-all"} {
		if out, err := run("reader", endpoint, "lfs", "locks"); err == nil {
			t.Fatal("a listing succeeded while the remote failed", endpoint, out)
		} else {
			t.Log("while the remote failed,", endpoint, "answered:", strings.TrimSpace(out))
		}
	}
	// A remote without locking adds no locks to the group.
	remoteFault.Store(http.StatusNotFound)
	want("group listing with a remote without locking", locks("reader", "lock-all"), "art.bin@"+admin.Actor)
	remoteFault.Store(0)

	// Once the locker unlocks model.bin at the remote, the proxy no longer
	// lists it.
	if out := must("locker", "lock-origin", "lfs", "unlock", "model.bin"); !strings.Contains(out, "Unlocked model.bin") {
		t.Fatal("git lfs unlock at the remote", out)
	}
	want("proxy listing after the unlock", locks("reader", "lock-remote"), "texture.bin@lfs-locker")

	// Another tenant lists neither.
	for _, repo := range []string{"lock-remote", "lock-all"} {
		if w := mavenHTTP(t, s, intruder, "GET", "/lfs/"+repo+"/locks", "", "Accept", gitLFSMedia); w.Code != 404 {
			t.Fatal("another tenant listed", repo, w.Code, w.Body.String())
		}
	}
}
