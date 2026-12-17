//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vcs"
)

// VCS repositories with stock git: release tags are pushed over the smart
// HTTP protocol and cloned over the dumb HTTP protocol, with the token in
// git's .netrc. Branches, moved tags and atomic pushes containing them are
// refused; a wrong token, a reader pushing and an ungranted reader of a
// restricted repository are refused; search finds the tags; retiring a
// tag hides it until it is restored; a group resolves the repository from
// its holding member; a proxy mirrors a stock git http-backend upstream,
// including tags added later; replication carries the repository to
// another tenant.
func TestVCSRepositoriesWithStockGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "vcs-other", false)
	defer done()
	p.repositories("vcs-a", store.VCSFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-private", Format: store.VCSFormat, Mode: "hosted", Access: "restricted"})
	host := strings.TrimPrefix(p.base, "http://")
	hostname, _, _ := strings.Cut(host, ":")
	type client struct{ home string }
	newClient := func(token string) client {
		home := t.TempDir()
		os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine "+hostname+" login git password "+token+"\n"), 0600)
		return client{home}
	}
	run := func(c client, dir string, want bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "credential.helper=", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + c.home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatal("git", args, err, string(out))
		}
		return string(out)
	}
	writer := newClient(p.sourceOwner)
	work := t.TempDir()
	run(writer, work, true, "init", "-q")
	commit := func(c client, dir, file, body, message string) {
		t.Helper()
		os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0700)
		os.WriteFile(filepath.Join(dir, file), []byte(body), 0600)
		run(c, dir, true, "add", "-A")
		run(c, dir, true, "commit", "-q", "-m", message)
	}
	commit(writer, work, "README", "tool\n", "first")
	commit(writer, work, "src/tool.sh", "echo 1.0.0\n", "release 1.0.0")
	run(writer, work, true, "tag", "-a", "v1.0.0", "-m", "Release 1.0.0")
	commit(writer, work, "src/tool.sh", "echo 1.1.0\n", "release 1.1.0")
	run(writer, work, true, "tag", "v1.1.0")
	remote := p.base + "/vcs/vcs-a/team/tool.git"
	run(writer, work, true, "push", remote, "v1.0.0")
	run(writer, work, true, "push", remote, "v1.1.0")
	run(writer, work, true, "push", newPrivate(p.base), "v1.0.0")
	// Branches, moved tags and an atomic push containing either are refused.
	if out := run(writer, work, false, "push", remote, "main"); !strings.Contains(out, "only release tags") {
		t.Fatal("branch push", out)
	}
	run(writer, work, true, "tag", "-f", "v1.0.0", "HEAD")
	if out := run(writer, work, false, "push", "-f", remote, "v1.0.0"); !strings.Contains(out, "immutable") {
		t.Fatal("moved tag", out)
	}
	run(writer, work, true, "tag", "v2.0.0")
	run(writer, work, false, "push", "--atomic", remote, "v2.0.0", "main")
	reader := newClient(provisionReader(t, p, "vcs-consumer"))
	if out := run(reader, t.TempDir(), true, "ls-remote", remote); strings.Contains(out, "v2.0.0") || !strings.Contains(out, "refs/tags/v1.0.0^{}") || !strings.Contains(out, "refs/heads/main") {
		t.Fatal("ls-remote", out)
	}
	clone := func(c client, url, branch string) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "clone")
		args := []string{"clone", "-q"}
		if branch != "" {
			args = append(args, "--branch", branch)
		}
		run(c, t.TempDir(), true, append(args, url, dir)...)
		run(c, dir, true, "fsck", "--strict", "--no-dangling")
		body, _ := os.ReadFile(filepath.Join(dir, "src", "tool.sh"))
		return string(body)
	}
	if got := clone(reader, remote, "v1.0.0"); got != "echo 1.0.0\n" {
		t.Fatal("clone v1.0.0", got)
	}
	if got := clone(reader, remote, ""); got != "echo 1.1.0\n" {
		t.Fatal("clone of the newest tag", got)
	}
	// Credentials and grants.
	run(newClient("not-a-valid-token-for-this-registry-0000"), t.TempDir(), false, "ls-remote", remote)
	run(reader, work, false, "push", remote, "v2.0.0")
	outsider := newClient(provisionReader(t, p, "vcs-outsider"))
	run(outsider, t.TempDir(), false, "ls-remote", newPrivate(p.base))
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/search?q=tool", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "team/tool.git/refs/tags/v1.1.0") {
		t.Fatal("search", w.Code, w.Body.String())
	}
	// Lifecycle: retiring v1.1.0 hides it, and main falls back, until restored.
	tagPath := vcs.TagPath("team/tool", "v1.1.0")
	state, err := p.s.DB.ArtifactState(context.Background(), p.source, "vcs-a", tagPath)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	head := strings.TrimSpace(run(writer, work, true, "rev-parse", "v1.1.0"))
	input := store.ArtifactStateRequest{Path: tagPath, Digest: crypt.Digest([]byte(head + "\n")), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture release"}
	if w := api("PUT", "/api/v1/repositories/vcs-a/artifacts/lifecycle", input, "vcs-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if out := run(reader, t.TempDir(), true, "ls-remote", remote); strings.Contains(out, "v1.1.0") {
		t.Fatal("a retired tag is still listed", out)
	}
	if got := clone(reader, remote, ""); got != "echo 1.0.0\n" {
		t.Fatal("main did not fall back to the remaining release", got)
	}
	state, _ = p.s.DB.ArtifactState(context.Background(), p.source, "vcs-a", tagPath)
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture release"
	if w := api("PUT", "/api/v1/repositories/vcs-a/artifacts/lifecycle", input, "vcs-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if got := clone(reader, remote, "v1.1.0"); got != "echo 1.1.0\n" {
		t.Fatal("the restored tag", got)
	}
	// A group resolves the repository from the member holding it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-empty", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "vcs-all", Format: store.VCSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"vcs-empty", "vcs-a"}}})
	if got := clone(reader, p.base+"/vcs/vcs-all/team/tool.git", "v1.0.0"); got != "echo 1.0.0\n" {
		t.Fatal("clone through the group", got)
	}
	run(writer, work, false, "push", p.base+"/vcs/vcs-all/team/tool.git", "v2.0.0")
	// A proxy mirrors a stock git http-backend upstream.
	upstreamRoot := t.TempDir()
	bare := filepath.Join(upstreamRoot, "upstream", "lib.git")
	run(writer, t.TempDir(), true, "init", "-q", "--bare", bare)
	lib := t.TempDir()
	run(writer, lib, true, "init", "-q")
	commit(writer, lib, "src/tool.sh", "echo lib 1\n", "lib 1")
	run(writer, lib, true, "tag", "-a", "v1", "-m", "lib 1")
	run(writer, lib, true, "push", "-q", bare, "main", "v1")
	backend := httptest.NewServer(&cgi.Handler{Path: git, Root: "/git", Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + upstreamRoot, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "HOME=" + t.TempDir()}})
	defer backend.Close()
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "vcs-proxy", Format: store.VCSFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: backend.URL + "/git/", Networks: p.s.PrivateUpstreamNetworks},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	replicaReader := newClient(p.replicaReader)
	proxied := p.base + "/vcs/vcs-proxy/upstream/lib.git"
	if got := clone(replicaReader, proxied, "v1"); got != "echo lib 1\n" {
		t.Fatal("clone through the proxy", got)
	}
	commit(writer, lib, "src/tool.sh", "echo lib 2\n", "lib 2")
	run(writer, lib, true, "tag", "-a", "v2", "-m", "lib 2")
	run(writer, lib, true, "push", "-q", bare, "main", "v2")
	// The proxy's cached refs (fresh for one second) must expire first.
	time.Sleep(1100 * time.Millisecond)
	if got := clone(replicaReader, proxied, ""); got != "echo lib 2\n" {
		t.Fatal("the proxy did not follow the upstream's new release", got)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/vcs/vcs-proxy/upstream/lib.git/info/refs?service=git-receive-pack", ""); w.Code != http.StatusForbidden {
		t.Fatal("a proxy offered pushes", w.Code)
	}
	// Retention keeps each git repository's newest release tag (ADR 0155):
	// older tags are retired and leave the refs, until restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-retained", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"})
	retainedRemote := p.base + "/vcs/vcs-retained/team/tool.git"
	for _, tag := range []string{"v1.0.0", "v1.1.0", "v2.0.0"} {
		run(writer, work, true, "push", retainedRemote, tag)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "vcs-retained", 1)
	if progress["retired"] != int64(2) || items[vcs.TagPath("team/tool", "v2.0.0")].Status != "newest" || items[vcs.TagPath("team/tool", "v1.0.0")].Status != "eligible" {
		t.Fatal("tag retention", progress, items)
	}
	if out := run(reader, t.TempDir(), true, "ls-remote", "--tags", retainedRemote); strings.Contains(out, "v1.0.0") || strings.Contains(out, "v1.1.0") || !strings.Contains(out, "refs/tags/v2.0.0") {
		t.Fatal("refs after retention", out)
	}
	run(reader, t.TempDir(), false, "clone", "-q", "--branch", "v1.1.0", retainedRemote, filepath.Join(t.TempDir(), "retired"))
	restoreRetired(t, p.s, p.sourceOwner, "vcs-retained", items[vcs.TagPath("team/tool", "v1.1.0")])
	if out := run(reader, t.TempDir(), true, "ls-remote", "--tags", retainedRemote); !strings.Contains(out, "refs/tags/v1.1.0") || strings.Contains(out, "v1.0.0") {
		t.Fatal("refs after restore", out)
	}
	// Replication carries the tags and their objects.
	if got := p.replicate("vcs-a"); got["copied"] < 3 {
		t.Fatal("replication", got)
	}
	if got := clone(replicaReader, remote2(p.base), "v1.1.0"); got != "echo 1.1.0\n" {
		t.Fatal("clone from the replica", got)
	}
}

func newPrivate(base string) string { return base + "/vcs/vcs-private/team/tool.git" }

// remote2 is the replica's copy, in the other tenant, at the same path.
func remote2(base string) string { return base + "/vcs/vcs-a/team/tool.git" }
