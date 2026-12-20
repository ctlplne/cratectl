//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A Git LFS group with git_lfs_failover fails over between remotes (ADR
// 0228). With its first proxy member's remote down, stock git-lfs clones
// through the group with every object from the next proxy member, whose
// remote holds the same objects, while a group without the setting stops at
// the unavailable member; with both remotes up the first member still
// serves. A member that
// requires review is never passed over, nor is one that denied an object, so
// failing over releases nothing a member would withhold; with every remote
// down the clone fails.
func TestGitLFSGroupFailsOverBetweenRemotesWithStockGitLFS(t *testing.T) {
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
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, remoteReader := provision("lfs-failover-reader"), provision("lfs-failover-remote")

	// Two remotes, each a hosted repository behind a path that can go down
	// (answering 503) on demand.
	var eastDown, westDown atomic.Bool
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if eastDown.Load() && strings.HasPrefix(r.URL.Path, "/lfs/lfs-east/") || westDown.Load() && strings.HasPrefix(r.URL.Path, "/lfs/lfs-west/") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.ServeHTTP(w, r)
	})}}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	server.Start()
	defer server.Close()
	proxy := func(name, origin string, review bool) store.Repository {
		s.UpstreamCredentials[admin.Tenant+"/"+origin] = UpstreamCredential{Value: remoteReader, AllowedURL: base + "/lfs/" + origin + "/"}
		return store.Repository{Name: name, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", RequireReview: review,
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: base + "/lfs/" + origin + "/", Networks: s.PrivateUpstreamNetworks, CredentialRef: origin},
				DownloadSources: []upstream.Config{{URL: base + "/lfs/_grant/", Networks: s.PrivateUpstreamNetworks}},
				Cache:           store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600, NegativeSeconds: 1}}}
	}
	group := func(name string, failover bool, members ...string) store.Repository {
		return store.Repository{Name: name, Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, GitLFSFailover: failover}}
	}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "lfs-east", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "lfs-west", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		proxy("east", "lfs-east", false), proxy("west", "lfs-west", false), proxy("east-reviewed", "lfs-east", true),
		group("hosts", true, "east", "west"), group("reviewed-first", true, "east-reviewed", "west"), group("strict", false, "east", "west"))
	for _, refused := range []store.Repository{
		{Name: "lfs-failover-proxy", Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{GitLFSFailover: true,
			Upstream: &upstream.Config{URL: base + "/lfs/lfs-east/", Networks: s.PrivateUpstreamNetworks}}},
		{Name: "lfs-failover-generic", Format: "generic", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{GitLFSFailover: true}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, refused) }); err == nil {
			t.Fatal("failover accepted outside a Git LFS group", refused.Name)
		}
	}

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": owner, "reader": reader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"transfer\"]\n\tmaxretries = 1\n" + gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) string {
		t.Helper()
		out, err := run(actor, dir, args...)
		if err != nil {
			t.Fatal("git", actor, args, err, out)
		}
		return out
	}

	// The writer pushes the same commit, with its LFS objects, to both
	// remotes.
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	files := map[string][]byte{}
	commit := func(names ...string) {
		t.Helper()
		for _, name := range names {
			files[name] = bytes.Repeat([]byte(name+"\n"), 9000)
			if err := os.WriteFile(filepath.Join(work, name), files[name], 0600); err != nil {
				t.Fatal(err)
			}
		}
		must("writer", work, append([]string{"add", ".gitattributes"}, names...)...)
		must("writer", work, "commit", "--quiet", "-m", strings.Join(names, " "))
		for _, origin := range []string{"lfs-east", "lfs-west"} {
			bare := filepath.Join(private, origin+".git")
			if _, err := os.Stat(bare); err != nil {
				must("writer", private, "init", "--bare", "--quiet", bare)
				must("writer", work, "remote", "add", origin, bare)
			}
			must("writer", work, "-c", "lfs.url="+base+"/lfs/"+origin, "push", "--quiet", origin, "main")
		}
	}
	commit("model.bin", "texture.bin")
	clones := 0
	clone := func(endpoint string) (string, error) {
		t.Helper()
		clones++
		dir := filepath.Join(private, "clone-"+strconv.Itoa(clones))
		out, err := run("reader", private, "-c", "lfs.url="+base+"/lfs/"+endpoint, "clone", "--quiet", filepath.Join(private, "lfs-east.git"), dir)
		if err != nil {
			return out, err
		}
		for name, want := range files {
			if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
				t.Fatal("cloned file", endpoint, name, err)
			}
		}
		return out, nil
	}
	holds := func(repo, name string) bool {
		t.Helper()
		entries, _, err := s.DB.ReplicationEntries(ctx, admin, repo, "", store.ReplicationPageLimit)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Path == store.GitLFSObjectPath(crypt.Digest(files[name])) && entry.Digest == crypt.Digest(files[name]) {
				return true
			}
		}
		return false
	}

	// With the first member's remote down, a group without failover stops
	// at it, and one with failover gets every object from the next member.
	eastDown.Store(true)
	if out, err := clone("strict"); err == nil {
		t.Fatal("a group without failover passed over an unavailable member", out)
	}
	if out, err := clone("hosts"); err != nil {
		t.Fatal("a clone through the group with the first remote down", err, out)
	}
	for _, name := range []string{"model.bin", "texture.bin"} {
		if holds("east", name) || !holds("west", name) {
			t.Fatal("the group did not fail over to the next member", name)
		}
	}
	// A first member that requires review would withhold what it fetched,
	// so it is not passed over.
	if out, err := clone("reviewed-first"); err == nil {
		t.Fatal("a clone passed over a member that requires review", out)
	}

	// With every remote down a new object fails; with the next remote back
	// it comes from there.
	eastDown.Store(false)
	commit("new.bin")
	eastDown.Store(true)
	westDown.Store(true)
	if out, err := clone("hosts"); err == nil {
		t.Fatal("a clone succeeded with every remote down", out)
	}
	// A failed retrieval is cached for two seconds (docs/operator/git-lfs.md).
	recovered := func() { time.Sleep(3 * time.Second) }
	westDown.Store(false)
	recovered()
	if out, err := clone("hosts"); err != nil || holds("east", "new.bin") || !holds("west", "new.bin") {
		t.Fatal("a clone once the next remote was back", err, out)
	}

	// With both remotes up the first member serves a new object, and a
	// denial there is not passed over once its remote is down.
	eastDown.Store(false)
	recovered()
	commit("art.bin")
	if out, err := clone("hosts"); err != nil || !holds("east", "art.bin") || holds("west", "art.bin") {
		t.Fatal("the first member did not serve with its remote up", err, out)
	}
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, "east", store.GitLFSObjectPath(crypt.Digest(files["art.bin"])), crypt.Digest(files["art.bin"]), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	eastDown.Store(true)
	if out, err := clone("hosts"); err == nil || holds("west", "art.bin") {
		t.Fatal("a clone passed over a member that denied an object", err, out)
	}
	decide("allowed")
	if out, err := clone("hosts"); err != nil {
		t.Fatal("a clone once the denial was lifted", err, out)
	}
}
