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

// huggingFaceStorageHosts are the Hugging Face Hub's signed storage
// authorities: its CDN, its Xet bridge and its earlier LFS CDNs.
var huggingFaceStorageHosts = []string{"us.aws.cdn.hf.co", "eu.aws.cdn.hf.co", "cas-bridge.xethub.hf.co", "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co", "cdn-lfs-eu-1.hf.co", "cdn-lfs.huggingface.co"}

// Stock git clones a repository from a public Git host, the Hugging Face Hub
// (https://huggingface.co), while stock git-lfs fetches its LFS objects
// through a cratectl Git LFS proxy of the host's own LFS server. The host's
// batch API answers with download actions on its signed storage, which the
// proxy follows only to configured download sources. Every LFS file hashes to
// its pointer, the proxy holds each object and a second clone with an empty
// local cache reads them. A group spans two independent hosts, a proxy of a
// local remote holding the same objects and the Hub's proxy: with the local
// remote down the group fails over to the Hub's copies (ADR 0228), and with
// it up the local member serves. A local denial of one object at the Hub's
// proxy fails a fresh clone until it is lifted.
func TestGitLFSProxyOfAPublicGitHostWithStockGitLFS(t *testing.T) {
	if publicJourney(t) {
		return
	}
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
	reader, mirrorReader := provision("lfs-public-reader"), provision("lfs-public-mirror")

	// The local remote is a hosted repository behind a path that can go
	// down (answering 503) on demand.
	var mirrorDown atomic.Bool
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mirrorDown.Load() && strings.HasPrefix(r.URL.Path, "/lfs/lfs-mirror/") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		s.ServeHTTP(w, r)
	})}}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	server.Start()
	defer server.Close()

	const repository, proxy = "https://huggingface.co/hf-internal-testing/tiny-random-BertModel", "lfs-public"
	public := []string{"0.0.0.0/0", "::/0"}
	var sources []upstream.Config
	for _, host := range huggingFaceStorageHosts {
		sources = append(sources, upstream.Config{URL: "https://" + host + "/", Networks: public, AllowSignedQuery: true})
	}
	s.UpstreamCredentials[admin.Tenant+"/lfs-mirror"] = UpstreamCredential{Value: mirrorReader, AllowedURL: base + "/lfs/lfs-mirror/"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: proxy, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: repository + ".git/info/lfs/", Networks: public}, DownloadSources: sources,
				Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}},
		store.Repository{Name: "lfs-mirror", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mirror", Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: base + "/lfs/lfs-mirror/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "lfs-mirror"},
				DownloadSources: []upstream.Config{{URL: base + "/lfs/_grant/", Networks: s.PrivateUpstreamNetworks}},
				Cache:           store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600, NegativeSeconds: 1}}},
		store.Repository{Name: "hosts", Format: store.GitLFSFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{"mirror", proxy}, GitLFSFailover: true}})

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	clones := 0
	// git runs stock git with an isolated configuration in which only the
	// cratectl address has a credential helper, so the public host is never
	// offered a cratectl token.
	gitAs := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		home := filepath.Join(private, "home-"+crypt.Digest([]byte(token))[:8])
		config := filepath.Join(home, ".gitconfig")
		if _, err := os.Stat(config); err != nil {
			body := "[user]\n\tname = cratectl\n\temail = cratectl@example.test\n[init]\n\tdefaultBranch = main\n" +
				"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
				"[lfs \"transfer\"]\n\tmaxretries = 1\n" +
				"[credential \"" + base + "\"]\n\thelper = \"!f() { test \\\"$1\\\" = get && cat \\\"$GIT_CONFIG_GLOBAL.credential\\\"; }; f\"\n"
			if err := os.MkdirAll(home, 0o700); err != nil || os.WriteFile(config, []byte(body), 0o600) != nil ||
				os.WriteFile(config+".credential", []byte("username=lfs\npassword="+token+"\n"), 0o600) != nil {
				t.Fatal("client configuration", err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "GIT_CONFIG_GLOBAL=" + config, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0",
			"NO_PROXY=*", "no_proxy=*", "LC_ALL=C"}
		err := cmd.Run()
		return out.String(), err
	}
	// clone clones the public repository into a new directory, whose local
	// object cache starts empty, with lfs.url at a cratectl endpoint, and checks that every LFS file was
	// checked out with bytes hashing to its pointer. It returns the object
	// IDs by path.
	clone := func(endpoint string) (string, map[string]string, string, error) {
		t.Helper()
		clones++
		dir := filepath.Join(private, "clone-"+strconv.Itoa(clones))
		out, err := gitAs(reader, private, "-c", "lfs.url="+base+"/lfs/"+endpoint, "clone", repository, dir)
		if err != nil {
			return dir, nil, out, err
		}
		listed, err := gitAs(reader, dir, "lfs", "ls-files", "--long")
		if err != nil {
			t.Fatal("git lfs ls-files", err, listed)
		}
		found := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(listed), "\n") {
			fields := strings.SplitN(line, " ", 3)
			if len(fields) != 3 || len(fields[0]) != 64 || fields[1] != "*" {
				t.Fatal("an LFS file was not checked out", line)
			}
			data, err := os.ReadFile(filepath.Join(dir, fields[2]))
			if err != nil || crypt.Digest(data) != fields[0] {
				t.Fatal("an LFS file does not hash to its pointer", fields[2], err)
			}
			found[fields[2]] = fields[0]
		}
		if len(found) == 0 {
			t.Fatal("the repository holds no LFS files", listed)
		}
		return dir, found, out, nil
	}
	holds := func(repo, oid string) bool {
		t.Helper()
		entries, _, err := s.DB.ReplicationEntries(ctx, admin, repo, "", store.ReplicationPageLimit)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Path == store.GitLFSObjectPath(oid) && entry.Digest == oid {
				return true
			}
		}
		return false
	}

	dir, first, out, err := clone(proxy)
	if err != nil {
		t.Fatal("clone through the proxy", err, out)
	}
	largest, size := "", int64(-1)
	for path, oid := range first {
		if !holds(proxy, oid) {
			t.Fatal("the proxy does not hold an object it served", path, oid)
		}
		if info, err := os.Stat(filepath.Join(dir, path)); err == nil && info.Size() > size {
			largest, size = oid, info.Size()
		}
	}
	if _, again, out, err := clone(proxy); err != nil || len(again) != len(first) {
		t.Fatal("a second clone with an empty local cache", err, out, again)
	}

	// The writer pushes the same objects to the local remote, from a copy
	// of the clone.
	if out, err := gitAs(owner, dir, "-c", "lfs.url="+base+"/lfs/lfs-mirror", "lfs", "push", "--all", "origin"); err != nil {
		t.Fatal("git lfs push to the local remote", err, out)
	}
	// With the local remote down the group fails over to the Hub's copies;
	// with it up the local member serves.
	mirrorDown.Store(true)
	if _, _, out, err := clone("hosts"); err != nil {
		t.Fatal("a clone through the group with the local remote down", err, out)
	}
	for _, oid := range first {
		if holds("mirror", oid) {
			t.Fatal("the local member served while its remote was down", oid)
		}
	}
	// A failed retrieval is cached for two seconds (docs/operator/git-lfs.md).
	mirrorDown.Store(false)
	time.Sleep(3 * time.Second)
	if _, _, out, err := clone("hosts"); err != nil {
		t.Fatal("a clone through the group with both hosts up", err, out)
	}
	for _, oid := range first {
		if !holds("mirror", oid) {
			t.Fatal("the local member did not serve with its remote up", oid)
		}
	}

	// A local denial of one object fails a fresh clone until it is lifted.
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, proxy, store.GitLFSObjectPath(largest), largest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if _, _, out, err := clone(proxy); err == nil {
		t.Fatal("a clone smudged a denied object", out)
	}
	decide("allowed")
	if _, _, out, err := clone(proxy); err != nil {
		t.Fatal("a clone once the denial was lifted", err, out)
	}
}
