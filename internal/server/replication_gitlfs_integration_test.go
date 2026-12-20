//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock git and git-lfs push objects to a source tenant's Git LFS repository;
// a replica in another tenant pulls them, and a reader clones through the
// replica with the source's exact bytes. The replica refuses uploads, and a
// denial at the source withdraws the object so a clone fails.
func TestReplicationPullsGitLFSObjectsWithStockGitLFS(t *testing.T) {
	replicationGitLFSJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsGitLFSObjectsWithStockGitLFS(t *testing.T) {
	replicationGitLFSJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesGitLFSObjectsWithStockGitLFS(t *testing.T) {
	replicationGitLFSJourney(t, true, false)
}

// A release of Git LFS objects: stock git pushes a commit whose two tracked
// files go to a hosted build LFS repository. Before promotion a clone that
// fetches its LFS objects from the stage fails; a release naming both
// objects, approved and promoted, records them there, and stock git-lfs then
// materializes the exact files from the stage.
func TestReleasesPromoteGitLFSObjectsWithStockGitLFS(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	const builds, prod = "lfs-builds", "lfs-prod"
	f, done := newReleaseFixture(t, "lfs-releases", store.GitLFSFormat, builds, prod)
	defer done()
	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": f.builder, "reader": f.reader} {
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
	must := func(actor, dir string, args ...string) {
		t.Helper()
		if out, err := run(actor, dir, args...); err != nil {
			t.Fatal("git", args, err, out)
		}
	}
	version, _ := run("writer", private, "lfs", "version")
	t.Logf("stock %s", strings.TrimSpace(version))
	remote, work := filepath.Join(private, "remote.git"), filepath.Join(private, "work")
	must("writer", private, "init", "--bare", "--quiet", remote)
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+f.p.base+"/lfs/"+builds+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"model.bin": bytes.Repeat([]byte("released model\n"), 12000), "texture.bin": bytes.Repeat([]byte("released texture\n"), 4000)}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(work, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")
	clones := 0
	clone := func() (string, string, error) {
		clones++
		dir := filepath.Join(private, "clone-"+strconv.Itoa(clones))
		out, err := run("reader", private, "-c", "lfs.url="+f.p.base+"/lfs/"+prod, "clone", "--quiet", remote, dir)
		return dir, out, err
	}
	if _, out, err := clone(); err == nil {
		t.Fatal("stock git-lfs fetched the objects from the stage before promotion", out)
	}
	var paths []string
	for _, body := range files {
		paths = append(paths, store.GitLFSObjectPath(crypt.Digest(body)))
	}
	if created := f.release("assets", "1.0.0", paths...); len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("assets", "1.0.0")
	dir, out, err := clone()
	if err != nil {
		t.Fatal("clone fetching LFS objects from the stage after promotion", err, out)
	}
	for name, want := range files {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatal("stock git-lfs materialized different bytes from the stage", name, err)
		}
	}
}

func replicationGitLFSJourney(t *testing.T, push, installations bool) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "lfs-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "assets"
	p.replicaRepositories(repo, store.GitLFSFormat)
	owner, replicaAdmin, replicaReader, base := p.sourceOwner, p.replicaAdmin, p.replicaReader, p.base

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": owner, "reader": replicaReader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"transfer\"]\n\tmaxretries = 1\n" +
			"[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && echo username=lfs && echo password=" + token + "; }; f\"\n"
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
	must := func(actor, dir string, args ...string) {
		t.Helper()
		if out, err := run(actor, dir, args...); err != nil {
			t.Fatal("git", args, err, out)
		}
	}
	version, _ := run("writer", private, "lfs", "version")
	t.Logf("stock %s", strings.TrimSpace(version))
	remote := filepath.Join(private, "remote.git")
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--bare", "--quiet", remote)
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+base+"/lfs/"+repo+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	model, texture := bytes.Repeat([]byte("replicated model\n"), 12000), bytes.Repeat([]byte("replicated texture\n"), 4000)
	for name, body := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if err := os.WriteFile(filepath.Join(work, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")

	if first := p.sync(repo); first["copied"] != 2 {
		t.Fatal("first pass", first)
	}
	clone := func(name string) (string, string, error) {
		dir := filepath.Join(private, name)
		out, err := run("reader", private, "-c", "lfs.url="+p.rbase+"/lfs/"+repo, "clone", "--quiet", remote, dir)
		return dir, out, err
	}
	dir, out, err := clone("clone")
	if err != nil {
		t.Fatal("clone through the replica", err, out)
	}
	for name, want := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatal("replica bytes differ", name, err)
		}
	}

	// The replica refuses uploads.
	raw, _ := json.Marshal(map[string]any{"operation": "upload", "objects": []map[string]any{{"oid": crypt.Digest([]byte("new")), "size": 3}}})
	if w := nugetHTTP(t, p.rs, replicaAdmin, http.MethodPost, "/lfs/"+repo+"/objects/batch", raw, gitLFSMedia, "Accept", gitLFSMedia); w.Code != 405 ||
		!strings.Contains(w.Body.String(), "read_only_replica") {
		t.Fatal("upload batch on a replica", w.Code, w.Body.String())
	}

	// A denial at the source withdraws the object from the replica.
	p.deny(repo, store.GitLFSObjectPath(crypt.Digest(model)), crypt.Digest(model))
	if pass := p.sync(repo); pass["withdrawn"] != 1 {
		t.Fatal("denial pass", pass)
	}
	if _, out, err := clone("denied"); err == nil {
		t.Fatal("clone smudged an object withdrawn at the source", out)
	}
}

// A Git LFS proxy is a replication source of the objects it cached (ADR
// 0197): a reader clones through a proxy of an origin with stock git and
// git-lfs, which caches the two objects main tracks, a hosted replica in
// another tenant pulls them from the proxy's feed, and a clone through the
// replica gets the origin's exact bytes. An object on a branch nobody
// fetched through the proxy stays away, and a denial at the proxy withdraws
// an object so a clone through the replica fails.
func TestReplicationPullsGitLFSProxyObjectsWithStockGitLFS(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "lfs-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "lfs-origin", "lfs-mirror", "lfs-edge"
	originURL := p.base + "/lfs/" + origin + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/lfs-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: mirror, Format: store.GitLFSFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "lfs-origin"},
				// A cratectl origin sends downloads to its grant endpoint and
				// marks them no-store.
				DownloadSources: []upstream.Config{{URL: p.base + "/lfs/_grant/", Networks: p.s.PrivateUpstreamNetworks}},
				Cache:           store.CacheSettings{FreshSeconds: 300, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	reader := provisionReader(t, p, "lfs-proxy-reader")

	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": p.sourceOwner, "reader": reader, "edge": p.replicaReader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			"[lfs \"transfer\"]\n\tmaxretries = 1\n" +
			"[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && echo username=lfs && echo password=" + token + "; }; f\"\n"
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
	must := func(actor, dir string, args ...string) {
		t.Helper()
		if out, err := run(actor, dir, args...); err != nil {
			t.Fatal("git", args, err, out)
		}
	}
	version, _ := run("writer", private, "lfs", "version")
	t.Logf("stock %s", strings.TrimSpace(version))
	remote, work := filepath.Join(private, "remote.git"), filepath.Join(private, "work")
	must("writer", private, "init", "--bare", "--quiet", remote)
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+p.base+"/lfs/"+origin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	model, texture, unread := bytes.Repeat([]byte("proxied model\n"), 12000), bytes.Repeat([]byte("proxied texture\n"), 4000), bytes.Repeat([]byte("never fetched\n"), 2000)
	for name, body := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if err := os.WriteFile(filepath.Join(work, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "assets")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")
	must("writer", work, "checkout", "--quiet", "-b", "extra")
	if err := os.WriteFile(filepath.Join(work, "unread.bin"), unread, 0600); err != nil {
		t.Fatal(err)
	}
	must("writer", work, "add", "unread.bin")
	must("writer", work, "commit", "--quiet", "-m", "extra")
	must("writer", work, "push", "--quiet", "origin", "extra")

	clone := func(actor, lfsURL, name string) (string, string, error) {
		dir := filepath.Join(private, name)
		out, err := run(actor, private, "-c", "lfs.url="+lfsURL, "clone", "--quiet", "--branch", "main", remote, dir)
		return dir, out, err
	}
	if _, out, err := clone("reader", p.base+"/lfs/"+mirror, "through-proxy"); err != nil {
		t.Fatal("clone through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass from the proxy", got)
	}
	dir, out, err := clone("edge", p.rbase+"/lfs/"+edge, "through-replica")
	if err != nil {
		t.Fatal("clone through the replica of the proxy", err, out)
	}
	for name, want := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatal("replica bytes differ", name, err)
		}
	}
	if _, err := p.rs.DB.ArtifactState(context.Background(), p.replica, edge, store.GitLFSObjectPath(crypt.Digest(unread))); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("an object nobody fetched through the proxy reached the replica", err)
	}

	// A denial at the proxy withdraws the object from the replica.
	p.deny(mirror, store.GitLFSObjectPath(crypt.Digest(model)), crypt.Digest(model))
	if pass := p.replicate(edge); pass["withdrawn"] != 1 {
		t.Fatal("denial pass", pass)
	}
	if _, out, err := clone("edge", p.rbase+"/lfs/"+edge, "denied"); err == nil {
		t.Fatal("clone smudged an object withdrawn at the proxy", out)
	}
}
