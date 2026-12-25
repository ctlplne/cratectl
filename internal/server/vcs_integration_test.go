//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cgi"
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
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vcs"
)

// VCS repositories with stock git: release tags are pushed over the smart
// HTTP protocol and cloned over the dumb HTTP protocol, with the token in
// git's .netrc. Branches, moved tags and atomic pushes containing them are
// refused; a wrong token, a reader pushing and an ungranted reader of a
// restricted repository are refused, as is a revoked credential, and
// another tenant's repository of the same name holds nothing of this
// tenant's; search finds the tags; retiring a tag hides it until it is
// restored, and a denied tag leaves the refs until the denial is lifted; a
// group resolves the repository from its holding member, and a denial there
// fails closed rather than falling through to a lower member's copy; a
// proxy mirrors a stock git http-backend upstream, including tags added
// later; replication carries the repository to another tenant.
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
	// Another tenant's repository of the same name holds nothing of this
	// tenant's: its reader finds no tags at the same address.
	if out, err := tryGit(git, newClient(p.replicaReader).home, t.TempDir(), "ls-remote", "--tags", remote); err == nil && strings.Contains(out, "refs/tags/") {
		t.Fatal("another tenant listed this tenant's tags", out)
	}
	// A revoked credential stops git at once.
	revoked := provisionReader(t, p, "vcs-revoked")
	if out := run(newClient(revoked), t.TempDir(), true, "ls-remote", remote); !strings.Contains(out, "refs/tags/v1.0.0") {
		t.Fatal("ls-remote before revocation", out)
	}
	if err := store.Revoke(context.Background(), p.ownerDSN, revoked); err != nil {
		t.Fatal(err)
	}
	run(newClient(revoked), t.TempDir(), false, "ls-remote", remote)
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
	// Policy: a denied tag leaves the refs, and main falls back to the
	// remaining release, until the denial is lifted.
	pairDecide(t, p, "vcs-a", tagPath, "denied")
	if out := run(reader, t.TempDir(), true, "ls-remote", remote); strings.Contains(out, "v1.1.0") || !strings.Contains(out, "refs/tags/v1.0.0") {
		t.Fatal("a denied tag is still listed", out)
	}
	if got := clone(reader, remote, ""); got != "echo 1.0.0\n" {
		t.Fatal("main did not fall back from the denied release", got)
	}
	run(reader, t.TempDir(), false, "clone", "-q", "--branch", "v1.1.0", remote, filepath.Join(t.TempDir(), "denied"))
	pairDecide(t, p, "vcs-a", tagPath, "allowed")
	if got := clone(reader, remote, "v1.1.0"); got != "echo 1.1.0\n" {
		t.Fatal("the allowed tag", got)
	}
	// A group resolves the repository from the member holding it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-empty", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "vcs-all", Format: store.VCSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"vcs-empty", "vcs-a"}}})
	if got := clone(reader, p.base+"/vcs/vcs-all/team/tool.git", "v1.0.0"); got != "echo 1.0.0\n" {
		t.Fatal("clone through the group", got)
	}
	run(writer, work, false, "push", p.base+"/vcs/vcs-all/team/tool.git", "v2.0.0")
	// The first member holding a repository owns it through a group even
	// while all its tags are denied: the group then offers none of them,
	// never a lower member's copy, until the denial is lifted (ADR 0094).
	// vcs-b's v1.0.0 is the moved tag, whose tree differs from vcs-a's.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-b", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "vcs-owned", Format: store.VCSFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"vcs-a", "vcs-b"}}})
	run(writer, work, true, "push", p.base+"/vcs/vcs-b/team/tool.git", "v1.0.0")
	if got := clone(reader, p.base+"/vcs/vcs-b/team/tool.git", "v1.0.0"); got != "echo 1.1.0\n" {
		t.Fatal("the lower member's own copy", got)
	}
	owned := p.base + "/vcs/vcs-owned/team/tool.git"
	if got := clone(reader, owned, "v1.0.0"); got != "echo 1.0.0\n" {
		t.Fatal("the group did not serve its owning member's tag", got)
	}
	ownedTags := []string{vcs.TagPath("team/tool", "v1.0.0"), tagPath}
	for _, path := range ownedTags {
		pairDecide(t, p, "vcs-a", path, "denied")
	}
	if out, _ := tryGit(git, reader.home, t.TempDir(), "ls-remote", "--tags", owned); strings.Contains(out, "refs/tags/v1.") {
		t.Fatal("the group listed tags its owning member withholds", out)
	}
	run(reader, t.TempDir(), false, "clone", "-q", "--branch", "v1.0.0", owned, filepath.Join(t.TempDir(), "fell-through"))
	for _, path := range ownedTags {
		pairDecide(t, p, "vcs-a", path, "allowed")
	}
	if got := clone(reader, owned, "v1.0.0"); got != "echo 1.0.0\n" {
		t.Fatal("the group after the denial was lifted", got)
	}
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
	// Two objects of one release requested at once: while the second request
	// rereads the refs, the first fill stores the release's tag with the
	// commit it reaches. The second must then serve the stored commit, not
	// fetch a pack that its new haves leave empty.
	tagID := strings.TrimSpace(run(writer, lib, true, "rev-parse", "v2"))
	commitID := strings.TrimSpace(run(writer, lib, true, "rev-parse", "v2^{commit}"))
	// The gate orders the two requests: the first fill's pack waits until
	// the second request has missed the cache and is rereading the refs,
	// which wait until the first fill is stored. The second request comes after
	// the first one's refs, whose answer it would share if it came during that read.
	var refsReads, packs atomic.Int64
	firstPack, secondRefs, releaseSecond, ended := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wait := func(event <-chan struct{}) {
			select {
			case <-event:
			case <-ended:
			}
		}
		if strings.HasSuffix(r.URL.Path, "/info/refs") && refsReads.Add(1) == 2 {
			close(secondRefs)
			wait(releaseSecond)
		}
		if strings.HasSuffix(r.URL.Path, "/git-upload-pack") && packs.Add(1) == 1 {
			close(firstPack)
			wait(secondRefs)
		}
		backend.Config.Handler.ServeHTTP(w, r)
	}))
	defer gate.Close()
	defer close(ended)
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "vcs-race", Format: store.VCSFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: gate.URL + "/git/", Networks: p.s.PrivateUpstreamNetworks},
		Cache:    store.CacheSettings{AllowNoStore: true}}})
	object := func(id string, done chan<- *httptest.ResponseRecorder) {
		r := httptest.NewRequest("GET", "/vcs/vcs-race/upstream/lib.git/objects/"+id[:2]+"/"+id[2:], nil)
		r.Header.Set("Authorization", "Bearer "+p.replicaReader)
		w := httptest.NewRecorder()
		p.s.ServeHTTP(w, r)
		done <- w
	}
	tagDone, commitDone := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go object(tagID, tagDone)
	select {
	case <-firstPack:
	case w := <-tagDone:
		t.Fatal("the tag object ended before its pack was asked for", w.Code, w.Body.String())
	}
	go object(commitID, commitDone)
	if w := <-tagDone; w.Code != 200 {
		t.Fatal("the tag object through the proxy", w.Code, w.Body.String())
	}
	close(releaseSecond)
	if w := <-commitDone; w.Code != 200 || w.Body.Len() == 0 {
		t.Fatal("an object stored by a concurrent fill", w.Code, w.Body.String())
	}
	if refs, fetched := refsReads.Load(), packs.Load(); refs != 2 || fetched != 1 {
		t.Fatal("the source was asked for the refs", refs, "times and for packs", fetched, "times")
	}
	// A proxy that keeps nothing fresh clones revalidated refs, and with its
	// source offline the stale window serves the cached release.
	staleWindowCheck(t, p, "vcs-proxy", func(name string) {
		if got := clone(replicaReader, p.base+"/vcs/"+name+"/upstream/lib.git", "v2"); got != "echo lib 2\n" {
			t.Fatal("clone through a never-fresh proxy", name, got)
		}
	})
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

// tryGit runs stock git with a client's HOME and reports its outcome
// without judging it.
func tryGit(git, home, dir string, args ...string) (string, error) {
	cmd := exec.Command(git, append([]string{"-c", "credential.helper="}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// remote2 is the replica's copy, in the other tenant, at the same path.
func remote2(base string) string { return base + "/vcs/vcs-a/team/tool.git" }

// A release of a VCS tag (ADR 0183). Stock git pushes an annotated tag whose
// history reaches more than 4,096 objects: more than a release manifest's
// 1,000 entries and more than one integrity batch. A release names the tag,
// and its manifest entry records the closure, every object the tag reaches,
// which the release keeps beside the manifest. Naming an object instead is
// refused. Promotion reads current policy: a denied object stops it until
// the denial is lifted. Promotion then copies the closure with the tag to
// the stage's repository, from which stock git clones the tag with the
// same object names and a complete history. A release bundle refuses the
// tag, whose objects it would not carry.
func TestReleasesPromoteVCSTagsWithStockGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	const builds, prod, name = "vcs-builds", "vcs-prod", "team/project"
	f, done := newReleaseFixture(t, "vcs-releases", store.VCSFormat, builds, prod)
	defer done()
	p := f.p
	hostname, _, _ := strings.Cut(strings.TrimPrefix(p.base, "http://"), ":")
	home := func(token string) string {
		h := t.TempDir()
		os.WriteFile(filepath.Join(h, ".netrc"), []byte("machine "+hostname+" login git password "+token+"\n"), 0600)
		return h
	}
	run := func(home, dir string, want bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "credential.helper=", "-c", "commit.gpgsign=false",
			"-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatal("git", args, err, string(out))
		}
		return string(out)
	}
	builder, work := home(f.builder), t.TempDir()
	run(builder, work, true, "init", "-q")
	// Two commits of many small files in fifty directories, written by
	// fast-import as one pack: the second rewrites the first 2,100 files.
	var stream strings.Builder
	mark := 0
	commitFiles := func(count int, prefix, message string) {
		files := []string{}
		for n := range count {
			mark++
			body := prefix + " " + strconv.Itoa(n) + "\n"
			stream.WriteString("blob\nmark :" + strconv.Itoa(mark) + "\ndata " + strconv.Itoa(len(body)) + "\n" + body + "\n")
			files = append(files, "M 100644 :"+strconv.Itoa(mark)+" data/"+strconv.Itoa(n%50)+"/"+strconv.Itoa(n)+".txt\n")
		}
		stream.WriteString("commit refs/heads/main\nauthor Test <test@example.invalid> 1767225600 +0000\ncommitter Test <test@example.invalid> 1767225600 +0000\n")
		stream.WriteString("data " + strconv.Itoa(len(message)) + "\n" + message + "\n" + strings.Join(files, "") + "\n")
	}
	commitFiles(2500, "first", "first")
	commitFiles(2100, "second", "second")
	importer := exec.Command(git, "fast-import", "--quiet")
	importer.Dir, importer.Stdin = work, strings.NewReader(stream.String())
	importer.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + builder, "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := importer.CombinedOutput(); err != nil {
		t.Fatal("git fast-import", err, string(out))
	}
	run(builder, work, true, "tag", "-a", "v1.0.0", "-m", "Release 1.0.0", "main")
	all := strings.Fields(run(builder, work, true, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
	if len(all) <= 4096 {
		t.Fatal("the fixture's tag reaches too few objects", len(all))
	}
	commit := strings.TrimSpace(run(builder, work, true, "rev-parse", "v1.0.0^{commit}"))
	tagObject := strings.TrimSpace(run(builder, work, true, "rev-parse", "v1.0.0"))
	run(builder, work, true, "push", p.base+"/vcs/"+builds+"/"+name+".git", "v1.0.0")

	// Naming an object instead of a tag is refused.
	objectOnly, _ := json.Marshal(map[string]any{"name": "project", "version": "0.9.0", "artifacts": []map[string]string{{"repository": builds, "path": vcs.ObjectPath(name, commit)}}})
	if code, out := f.call(f.builder, "POST", "/api/v1/releases", string(objectOnly)); code != 409 {
		t.Fatal("a release named a VCS object", code, out)
	}
	release := f.release("project", "1.0.0", vcs.TagPath(name, "v1.0.0"))
	if len(release.Manifest) != 1 || release.Manifest[0].Closure == nil || release.Manifest[0].Closure.Objects != len(all) || len(release.Manifest[0].Closure.Digest) != 64 {
		t.Fatalf("the release does not record the tag's closure of %d objects: %+v", len(all), release.Manifest)
	}

	// A denied object of the closure stops promotion until it is lifted.
	ctx := context.Background()
	blob := strings.TrimSpace(run(builder, work, true, "rev-parse", "v1.0.0:data/7/7.txt"))
	stored, err := p.s.DB.Artifact(ctx, p.source, builds, vcs.ObjectPath(name, blob))
	if err != nil {
		t.Fatal(err)
	}
	decide := func(decision string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"path": stored.Path, "digest": stored.Digest, "decision": decision})
		if code, out := f.call(p.sourceOwner, "PUT", "/api/v1/repositories/"+builds+"/decisions", string(body)); code != 200 {
			t.Fatal("decision", decision, code, out)
		}
	}
	if code, out := f.call(f.qa, "POST", "/api/v1/releases/project/1.0.0/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
		t.Fatal("approve", code, out)
	}
	decide("denied")
	if code, out := f.call(f.builder, "POST", "/api/v1/releases/project/1.0.0/promote", `{"stage": "prod"}`); code != 409 || !strings.Contains(out, vcs.ObjectPath(name, blob)) {
		t.Fatal("a release promoted a tag whose closure holds a denied object", code, out)
	}
	decide("allowed")
	if code, out := f.call(f.builder, "POST", "/api/v1/releases/project/1.0.0/promote", `{"stage": "prod"}`); code != 200 || !strings.Contains(out, strconv.Itoa(len(all))+" objects their VCS tags reach") {
		t.Fatal("promote", code, out)
	}

	// Stock git clones the promoted tag from the stage, with its history.
	clone := filepath.Join(t.TempDir(), "clone")
	reader := home(f.reader)
	run(reader, t.TempDir(), true, "clone", "-q", "--branch", "v1.0.0", p.base+"/vcs/"+prod+"/"+name+".git", clone)
	run(reader, clone, true, "fsck", "--strict", "--no-dangling")
	if got := strings.TrimSpace(run(reader, clone, true, "rev-parse", "HEAD")); got != commit {
		t.Fatal("the stage's tag names another commit", got, commit)
	}
	if got := strings.TrimSpace(run(reader, clone, true, "rev-parse", "v1.0.0")); got != tagObject {
		t.Fatal("the stage's tag object differs", got, tagObject)
	}
	if got := strings.Fields(run(reader, clone, true, "rev-list", "--count", "HEAD")); len(got) != 1 || got[0] != "2" {
		t.Fatal("the stage's tag lost its history", got)
	}
	if body, err := os.ReadFile(filepath.Join(clone, "data", "7", "2407.txt")); err != nil || string(body) != "first 2407\n" {
		t.Fatal("the stage's tree differs", err, string(body))
	}

	// A release bundle carries the tag with its closure's record (ADR 0186).
	if code, out := f.call(p.sourceOwner, "GET", "/api/v1/releases/project/1.0.0/bundle-document", ""); code != 200 || !strings.Contains(out, store.ReleaseBundleFormatV2) ||
		!strings.Contains(out, `"closure":{"objects":`+strconv.Itoa(len(all))) {
		t.Fatal("the bundle document does not carry the tag's closure", code, out)
	}
}
