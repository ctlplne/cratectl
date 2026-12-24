//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// podTool finds stock CocoaPods and the Ruby and gem home it runs with, so
// that a minimal Xcode project can be generated with its xcodeproj gem.
func podTool(t *testing.T) (pod, ruby, gemHome string) {
	t.Helper()
	pod, err := exec.LookPath("pod")
	if err != nil {
		t.Fatal("stock CocoaPods is required; integration never silently skips", err)
	}
	launcher, _ := os.ReadFile(pod)
	if m := regexp.MustCompile(`GEM_HOME="([^"]+)" exec "([^"]+)"`).FindSubmatch(launcher); m != nil {
		gemHome = string(m[1])
		inner, _ := os.ReadFile(string(m[2]))
		if line, _, _ := strings.Cut(string(inner), "\n"); strings.HasPrefix(line, "#!") {
			ruby = strings.TrimSpace(strings.TrimPrefix(line, "#!"))
		}
	}
	if ruby == "" {
		if ruby, err = exec.LookPath("ruby"); err != nil {
			t.Fatal("the Ruby that runs CocoaPods is required", err)
		}
	}
	return pod, ruby, gemHome
}

func podArchive(t *testing.T, name, body string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tw := tar.NewWriter(gz)
	files := map[string]string{name + "/Sources/" + name + ".swift": body, name + "/LICENSE": "MIT License\n"}
	for _, path := range []string{name + "/Sources/" + name + ".swift", name + "/LICENSE"} {
		tw.WriteHeader(&tar.Header{Name: path, Mode: 0644, Size: int64(len(files[path])), ModTime: time.Unix(1700000000, 0), Typeflag: tar.TypeReg})
		tw.Write([]byte(files[path]))
	}
	tw.Close()
	gz.Close()
	return buffer.Bytes()
}

func podSpecJSON(name, version string, deps map[string]string) []byte {
	spec := map[string]any{"name": name, "version": version, "summary": name + " for tests", "homepage": "https://acme.example.test/" + name, "license": map[string]string{"type": "MIT"},
		"authors": map[string]string{"Acme": "dev@acme.example.test"}, "source": map[string]string{"git": "https://elsewhere.example.test/" + name + ".git"},
		"platforms": map[string]string{"ios": "13.0"}, "source_files": name + "/Sources/**/*.swift", "swift_versions": []string{"5.0"}}
	if len(deps) > 0 {
		dependencies := map[string][]string{}
		for dep, requirement := range deps {
			dependencies[dep] = []string{requirement}
		}
		spec["dependencies"] = dependencies
	}
	raw, _ := json.Marshal(spec)
	return raw
}

type podEnvironment struct {
	t                    *testing.T
	pod, ruby, gemHome   string
	private, base, token string
	runs                 int
}

// install runs stock pod install for a fresh iOS project against one source
// and returns the Podfile.lock, or the failure output.
func (e *podEnvironment) install(source, token string, pods map[string]string) (string, error) {
	e.t.Helper()
	return e.installFor("ios", "13.0", source, token, pods)
}

// installFor runs stock pod install for a fresh project of the platform.
func (e *podEnvironment) installFor(platform, version, source, token string, pods map[string]string) (string, error) {
	e.t.Helper()
	e.runs++
	dir := filepath.Join(e.private, "app-"+strings.Repeat("x", e.runs))
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0700); err != nil {
		e.t.Fatal(err)
	}
	netrc := "machine 127.0.0.1 login token password " + token + "\n"
	if err := os.WriteFile(filepath.Join(home, ".netrc"), []byte(netrc), 0600); err != nil {
		e.t.Fatal(err)
	}
	generate := exec.Command(e.ruby, "-e", `require "xcodeproj"; p = Xcodeproj::Project.new(ARGV[0]); p.new_target(:application, "App", ARGV[1].to_sym, ARGV[2]); p.save`, filepath.Join(dir, "App.xcodeproj"), platform, version)
	generate.Env = []string{"GEM_HOME=" + e.gemHome, "PATH=/usr/bin:/bin", "HOME=" + home}
	if out, err := generate.CombinedOutput(); err != nil {
		e.t.Fatal("xcodeproj", err, string(out))
	}
	var podfile strings.Builder
	podfile.WriteString("source '" + source + "'\nplatform :" + platform + ", '" + version + "'\ninstall! 'cocoapods', :integrate_targets => false\ntarget 'App' do\n")
	for name, requirement := range pods {
		podfile.WriteString("  pod '" + name + "', '" + requirement + "'\n")
	}
	podfile.WriteString("end\n")
	if err := os.WriteFile(filepath.Join(dir, "Podfile"), []byte(podfile.String()), 0600); err != nil {
		e.t.Fatal(err)
	}
	cmd := exec.Command(e.pod, "install", "--no-ansi")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin:/opt/homebrew/bin", "HOME=" + home, "LANG=en_US.UTF-8", "CP_HOME_DIR=" + filepath.Join(dir, "cocoapods"), "COCOAPODS_DISABLE_STATS=true", "NO_PROXY=*", "no_proxy=*"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), err
	}
	lock, err := os.ReadFile(filepath.Join(dir, "Podfile.lock"))
	return string(lock), err
}

// Stock CocoaPods installs pods from hosted repositories through a group
// that resolves each pod from its owning member and from a read-only replica
// in another tenant, with credentials from .netrc. Podspecs are served with
// sources pointing at the stored archives; publishing a podspec before its
// archive, a mismatched podspec and an unsafe archive are refused.
func TestCocoaPodsHostedGroupAndReplicaWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-replica")
	defer done()
	p.repositories("pods-a", store.CocoaPodsFormat)
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "pods-b", Format: store.CocoaPodsFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "pods", Format: store.CocoaPodsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"pods-a", "pods-b"}}})
	publish := func(repo, name, version string, deps map[string]string) {
		t.Helper()
		base := "/cocoapods/" + repo + "/pods/" + name + "/" + version + "/"
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+".podspec.json", string(podSpecJSON(name, version, deps))); w.Code != 409 {
			t.Fatal("a podspec was accepted before its archive", w.Code, w.Body.String())
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+"-"+version+".tar.gz", string(podArchive(t, name, "public let "+strings.ToLower(name)+"Version = \""+version+"\"\n"))); w.Code != 201 {
			t.Fatal("archive", name, w.Code, w.Body.String())
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+".podspec.json", string(podSpecJSON("Other", version, deps))); w.Code != 400 {
			t.Fatal("a mismatched podspec was accepted", w.Code)
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+".podspec.json", string(podSpecJSON(name, version, deps))); w.Code != 201 {
			t.Fatal("podspec", name, w.Code, w.Body.String())
		}
	}
	publish("pods-a", "AcmeCore", "1.0.0", nil)
	publish("pods-a", "AcmeKit", "1.0.0", map[string]string{"AcmeCore": "~> 1.0"})
	publish("pods-b", "AcmeExtras", "2.0.0", nil)
	publish("pods-b", "AcmeKit", "9.9.9", nil)
	unsafe := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/cocoapods/pods-b/pods/Bad/1.0.0/Bad-1.0.0.tar.gz", "not an archive")
	if unsafe.Code != 400 {
		t.Fatal("an unsafe archive was accepted", unsafe.Code)
	}
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	reader := provisionReader(t, p, "pod-consumer")
	lock, err := e.install(p.base+"/cocoapods/pods/", reader, map[string]string{"AcmeKit": "~> 1.0", "AcmeExtras": "~> 2.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") || !strings.Contains(lock, "AcmeExtras (2.0.0)") {
		t.Fatal("pod install through the group", err, lock)
	}
	// The owning member wins: AcmeKit 9.9.9 in pods-b stays invisible.
	if out, err := e.install(p.base+"/cocoapods/pods/", reader, map[string]string{"AcmeKit": "9.9.9"}); err == nil {
		t.Fatal("the group served a shadowed version", out)
	}
	// Bad credentials fail.
	if out, err := e.install(p.base+"/cocoapods/pods/", "not-a-token", map[string]string{"AcmeKit": "~> 1.0"}); err == nil {
		t.Fatal("installed without a valid credential", out)
	}
	// A replica in another tenant re-checks every file and serves pod install.
	if got := p.replicate("pods-a"); got["copied"] != 4 {
		t.Fatal("replication", got)
	}
	lock, err = e.install(p.base+"/cocoapods/pods-a/", p.replicaReader, map[string]string{"AcmeKit": "~> 1.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") {
		t.Fatal("pod install from the replica", err, lock)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/cocoapods/pods-a/pods/AcmeNew/1.0.0/AcmeNew-1.0.0.tar.gz", string(podArchive(t, "AcmeNew", "x"))); w.Code < 400 {
		t.Fatal("the replica accepted a publication", w.Code)
	}
}

// Governance with stock CocoaPods: a restricted repository serves pod
// install only to granted readers until the grant is revoked; retiring a
// podspec through the lifecycle API removes the version from the CDN indexes
// and installs until it is restored; tenant search finds pods for readers
// while a denied pod stays hidden.
func TestCocoaPodsGovernanceWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-governance")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "private-pods", Format: store.CocoaPodsFormat, Mode: "hosted", Access: "restricted"})
	put := func(path string, body []byte) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/cocoapods/private-pods/"+path, string(body)); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}
	archive := podArchive(t, "AcmeSecure", "public let secure = 1\n")
	put("pods/AcmeSecure/1.0.0/AcmeSecure-1.0.0.tar.gz", archive)
	put("pods/AcmeSecure/1.0.0/AcmeSecure.podspec.json", podSpecJSON("AcmeSecure", "1.0.0", nil))
	put("pods/AcmeHidden/1.0.0/AcmeHidden-1.0.0.tar.gz", podArchive(t, "AcmeHidden", "x"))
	put("pods/AcmeHidden/1.0.0/AcmeHidden.podspec.json", podSpecJSON("AcmeHidden", "1.0.0", nil))
	reader := provisionReader(t, p, "secure-consumer")
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	source := p.base + "/cocoapods/private-pods/"
	want := map[string]string{"AcmeSecure": "~> 1.0"}
	if out, err := e.install(source, reader, want); err == nil {
		t.Fatal("an ungranted reader installed", out)
	}
	grant := func(read bool, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/private-pods/grants", `{"actor": "secure-consumer", "read": `+map[bool]string{true: "true", false: "false"}[read]+`, "write": false}`, "Idempotency-Key", key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "pod-grant")
	if lock, err := e.install(source, reader, want); err != nil || !strings.Contains(lock, "AcmeSecure (1.0.0)") {
		t.Fatal("granted install", err, lock)
	}
	if w := mavenHTTP(t, p.s, reader, "PUT", "/cocoapods/private-pods/pods/AcmeSecure/2.0.0/AcmeSecure-2.0.0.tar.gz", string(archive)); w.Code != 403 {
		t.Fatal("a reader published", w.Code)
	}
	grant(false, "pod-revoke")
	if out, err := e.install(source, reader, want); err == nil {
		t.Fatal("installed after revocation", out)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?package=AcmeSecure&format=cocoapods", ""); w.Code != 200 || strings.Contains(w.Body.String(), "AcmeSecure") {
		t.Fatal("package search after grant revocation", w.Code, w.Body.String())
	}
	grant(true, "pod-regrant")
	// Search: readers find pods; a denied pod is hidden.
	p.deny("private-pods", "pods/AcmeHidden/1.0.0/AcmeHidden.podspec.json", crypt.Digest(podSpecJSON("AcmeHidden", "1.0.0", nil)))
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?package=AcmeHidden", ""); w.Code != 200 || strings.Contains(w.Body.String(), "AcmeHidden") {
		t.Fatal("denied pod in package search", w.Code, w.Body.String())
	}
	w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=acme", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "pods/AcmeSecure/1.0.0/AcmeSecure.podspec.json") || strings.Contains(w.Body.String(), "AcmeHidden.podspec.json") {
		t.Fatal("search", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/cocoapods/private-pods/all_pods.txt", ""); w.Code != 200 || strings.Contains(w.Body.String(), "AcmeHidden") || !strings.Contains(w.Body.String(), "AcmeSecure") {
		t.Fatal("a denied pod was listed", w.Body.String())
	}
	// Lifecycle: retire the podspec, then restore it.
	path := "pods/AcmeSecure/1.0.0/AcmeSecure.podspec.json"
	state, err := p.s.DB.ArtifactState(ctx, p.source, "private-pods", path)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	endpoint := "/api/v1/repositories/private-pods/artifacts/lifecycle"
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(podSpecJSON("AcmeSecure", "1.0.0", nil)), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture pod"}
	if w := api("PUT", endpoint, input, "pod-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	shard := "all_pods_versions_" + strings.Join(podspec.Shard("AcmeSecure"), "_") + ".txt"
	if w := mavenHTTP(t, p.s, reader, "GET", "/cocoapods/private-pods/"+shard, ""); strings.Contains(w.Body.String(), "AcmeSecure") {
		t.Fatal("a retired version is still indexed", w.Body.String())
	}
	if out, err := e.install(source, reader, want); err == nil {
		t.Fatal("installed a retired pod", out)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/cocoapods/private-pods/"+path, string(podSpecJSON("AcmeSecure", "1.0.0", nil))); w.Code == 201 {
		t.Fatal("republished a retired podspec")
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, "private-pods", path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture pod"
	if w := api("PUT", endpoint, input, "pod-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if lock, err := e.install(source, reader, want); err != nil || !strings.Contains(lock, "AcmeSecure (1.0.0)") {
		t.Fatal("install after restore", err, lock)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/cocoapods/private-pods/all_pods.txt", ""); w.Code != 404 {
		t.Fatal("another tenant read the repository", w.Code)
	}
}

// Only a published podspec makes a version installable. An archive
// waiting for trunk push must not displace a working release.
func TestCocoaPodsRetentionWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-retention")
	defer done()
	const repo = "pod-retention"
	const base = "/cocoapods/" + repo + "/"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.CocoaPodsFormat, Mode: "hosted", Access: "tenant"})
	put := func(path string, data []byte) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+path, string(data)); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}
	old := podspec.Coordinate{Name: "AcmeKit", Version: "1.0.0"}
	newer := podspec.Coordinate{Name: old.Name, Version: "1.1.0"}
	dep := podspec.Coordinate{Name: "AcmeCore", Version: "1.0.0"}
	pending := podspec.Coordinate{Name: old.Name, Version: "2.0.0"}
	original := podArchive(t, old.Name, "public let revision = 1\n")
	put(dep.ArchivePath(), podArchive(t, dep.Name, "public let core = 1\n"))
	put(dep.SpecPath(), podSpecJSON(dep.Name, dep.Version, nil))
	put(old.ArchivePath(), original)
	put(old.SpecPath(), podSpecJSON(old.Name, old.Version, map[string]string{dep.Name: dep.Version}))
	put(newer.ArchivePath(), podArchive(t, newer.Name, "public let revision = 2\n"))
	put(newer.SpecPath(), podSpecJSON(newer.Name, newer.Version, map[string]string{dep.Name: dep.Version}))
	put(pending.ArchivePath(), podArchive(t, pending.Name, "public let revision = 3\n"))

	reader := provisionReader(t, p, "pod-reader")
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	install := func(version string) {
		t.Helper()
		lock, err := e.install(p.base+base, reader, map[string]string{old.Name: version})
		if err != nil || !strings.Contains(lock, old.Name+" ("+version+")") || !strings.Contains(lock, dep.Name+" ("+dep.Version+")") {
			t.Fatal("install", version, err, lock)
		}
	}
	install(old.Version)
	search := func(token string, c podspec.Coordinate, want bool) {
		t.Helper()
		query := url.Values{"format": {"cocoapods"}, "package": {c.Name}, "version": {c.Version}}
		w := mavenHTTP(t, p.s, token, "GET", "/api/v1/search?"+query.Encode(), "")
		var page struct{ Items []store.Artifact }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil ||
			want && (len(page.Items) != 1 || page.Items[0].Path != c.SpecPath()) || !want && len(page.Items) != 0 {
			t.Fatal("pod version search", c, want, w.Code, w.Body.String())
		}
	}
	search(reader, old, true)
	search(reader, pending, false)
	search(p.replicaReader, old, false)
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	if len(items) != 3 || progress["retired"] != int64(1) || items[old.SpecPath()].Status != "eligible" ||
		items[newer.SpecPath()].Status != "newest" || items[dep.SpecPath()].Status != "newest" {
		t.Fatal("retention by published pod version", progress, items)
	}
	install(newer.Version)
	search(reader, newer, true)
	search(reader, old, false)
	if lock, err := e.install(p.base+base, reader, map[string]string{old.Name: old.Version}); err == nil {
		t.Fatal("installed retired pod", lock)
	}
	for _, token := range []string{reader, p.sourceOwner} {
		if w := mavenHTTP(t, p.s, token, "GET", base+old.ArchivePath(), ""); w.Code != 404 {
			t.Fatal("retired archive", w.Code)
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", base+pending.ArchivePath(), ""); w.Code != 200 {
		t.Fatal("writer cannot lint pending version", w.Code)
	}
	restoreRetired(t, p.s, p.sourceOwner, repo, items[old.SpecPath()])
	install(old.Version)
	search(reader, old, true)
	if w := mavenHTTP(t, p.s, reader, "GET", base+old.ArchivePath(), ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), original) {
		t.Fatal("restored archive differs", w.Code)
	}
}

// A CocoaPods proxy in another tenant serves an upstream CDN source: stock
// CocoaPods installs a pod and its dependency through it, the proxy caching
// the shard index, the podspecs and the archives they name, which it serves
// from its own URLs pinned to their SHA-256. A missing pod is a 404 and the
// proxy is read-only.
func TestCocoaPodsProxyWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-proxy")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "upstream-pods", Format: store.CocoaPodsFormat, Mode: "hosted", Access: "tenant"})
	publish := func(name, version string, deps map[string]string) {
		t.Helper()
		base := "/cocoapods/upstream-pods/pods/" + name + "/" + version + "/"
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+"-"+version+".tar.gz", string(podArchive(t, name, "public let v = \""+version+"\"\n"))); w.Code != 201 {
			t.Fatal("archive", w.Code)
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", base+name+".podspec.json", string(podSpecJSON(name, version, deps))); w.Code != 201 {
			t.Fatal("podspec", w.Code)
		}
	}
	publish("AcmeCore", "1.0.0", nil)
	publish("AcmeKit", "1.0.0", map[string]string{"AcmeCore": "~> 1.0"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "pods-proxy", Format: store.CocoaPodsFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/cocoapods/upstream-pods/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-pods"},
			Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	lock, err := e.install(p.base+"/cocoapods/pods-proxy/", p.replicaReader, map[string]string{"AcmeKit": "~> 1.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") {
		t.Fatal("pod install through the proxy", err, lock)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/api/v1/search?format=cocoapods&package=AcmeKit&version=1.0.0", ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), store.PodProxySpecPath(podspec.Coordinate{Name: "AcmeKit", Version: "1.0.0"})) ||
		strings.Contains(w.Body.String(), "AcmeCore") || strings.Contains(w.Body.String(), "upstream-pods") {
		t.Fatal("cached podspec search", w.Code, w.Body.String())
	}
	w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-proxy/Specs/"+strings.Join(podspec.Shard("AcmeKit"), "/")+"/AcmeKit/1.0.0/AcmeKit.podspec.json", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), p.base+"/cocoapods/pods-proxy/pods/AcmeKit/1.0.0/AcmeKit-1.0.0.tar.gz") || strings.Contains(w.Body.String(), "upstream-pods") {
		t.Fatal("proxied podspec source", w.Code, w.Body.String())
	}
	for _, path := range []string{"pods/AcmeKit/1.0.0/AcmeKit-1.0.0.tar.gz", "pods/AcmeCore/1.0.0/AcmeCore-1.0.0.tar.gz", "cocoapods-proxy/specs/AcmeKit/1.0.0.json"} {
		a, err := p.s.DB.Artifact(context.Background(), p.replica, "pods-proxy", path)
		if err != nil || a.Digest == "" {
			t.Fatal("not cached", path, err)
		}
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-proxy/Specs/"+strings.Join(podspec.Shard("Missing"), "/")+"/Missing/1.0.0/Missing.podspec.json", ""); w.Code != 404 {
		t.Fatal("a missing pod", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/cocoapods/pods-proxy/pods/AcmeNew/1.0.0/AcmeNew-1.0.0.tar.gz", string(podArchive(t, "AcmeNew", "x"))); w.Code != 405 {
		t.Fatal("the proxy accepted a publication", w.Code)
	}
	// A second install is served from the proxy's cache.
	lock, err = e.install(p.base+"/cocoapods/pods-proxy/", p.replicaReader, map[string]string{"AcmeKit": "~> 1.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") {
		t.Fatal("second install", err, lock)
	}
	// A proxy that keeps nothing fresh installs from revalidated specs, and
	// with its source offline from its stale window.
	staleWindowCheck(t, p, "pods-proxy", func(name string) {
		lock, err := e.install(p.base+"/cocoapods/"+name+"/", p.replicaReader, map[string]string{"AcmeKit": "~> 1.0"})
		if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") {
			t.Fatal("pod install through a never-fresh proxy", name, err, lock)
		}
	})

	// Groups admit the proxy as a member next to a hosted repository. The
	// hosted member owns the pods it holds, so its AcmeCore replaces the
	// upstream's; the proxy answers only for pods no hosted member owns, under
	// the group's URLs, namespace owners and review.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "local-pods", Format: store.CocoaPodsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pods-group", Format: store.CocoaPodsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"local-pods", "pods-proxy"}}},
		store.Repository{Name: "pods-pinned", Format: store.CocoaPodsFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{"local-pods", "pods-proxy"}, NamespaceOwners: map[string]string{"pods/AcmeKit/": "local-pods"}}},
		store.Repository{Name: "pods-reviewed", Format: store.CocoaPodsFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{"local-pods", "pods-proxy"}}})
	localCore := podArchive(t, "AcmeCore", "public let v = \"local\"\n")
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/cocoapods/local-pods/pods/AcmeCore/1.0.0/AcmeCore-1.0.0.tar.gz", string(localCore)); w.Code != 201 {
		t.Fatal("local archive", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/cocoapods/local-pods/pods/AcmeCore/1.0.0/AcmeCore.podspec.json", string(podSpecJSON("AcmeCore", "1.0.0", nil))); w.Code != 201 {
		t.Fatal("local podspec", w.Code, w.Body.String())
	}
	specPath := func(name string) string {
		return "Specs/" + strings.Join(podspec.Shard(name), "/") + "/" + name + "/1.0.0/" + name + ".podspec.json"
	}
	shard := func(group, name string) string {
		t.Helper()
		w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/"+group+"/all_pods_versions_"+strings.Join(podspec.Shard(name), "_")+".txt", "")
		if w.Code != 200 {
			t.Fatal("group shard", group, name, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if got := shard("pods-group", "AcmeKit"); !strings.Contains(got, "AcmeKit/1.0.0\n") {
		t.Fatal("the group's shard lacks the proxy member's pod", got)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-group/all_pods.txt", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "AcmeKit\n") || !strings.Contains(w.Body.String(), "AcmeCore\n") {
		t.Fatal("the group's pod list", w.Code, w.Body.String())
	}
	w = mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-group/"+specPath("AcmeKit"), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), p.base+"/cocoapods/pods-group/pods/AcmeKit/1.0.0/AcmeKit-1.0.0.tar.gz") {
		t.Fatal("the group's podspec from its proxy member names the group's archive", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-group/pods/AcmeCore/1.0.0/AcmeCore-1.0.0.tar.gz", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), localCore) {
		t.Fatal("the proxy member answered for a pod the hosted member owns", w.Code)
	}
	group := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	lock, err = group.install(p.base+"/cocoapods/pods-group/", p.replicaReader, map[string]string{"AcmeKit": "~> 1.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") {
		t.Fatal("pod install through a group with a proxy member", err, lock)
	}
	// CocoaPods checks an HTTP source against the podspec's SHA-256, so the
	// install took the hosted member's AcmeCore bytes.
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-group/"+specPath("AcmeCore"), ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"sha256":"`+crypt.Digest(localCore)+`"`) || !strings.Contains(w.Body.String(), p.base+"/cocoapods/pods-group/pods/AcmeCore/") {
		t.Fatal("the group's AcmeCore podspec does not pin the hosted member's archive", w.Code, w.Body.String())
	}
	// A namespace owner confines a pod to its member, even one that does not
	// hold it; the group's review applies to its proxy member.
	if got := shard("pods-pinned", "AcmeKit"); strings.Contains(got, "AcmeKit/") {
		t.Fatal("a pinned pod was listed from the proxy member", got)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-pinned/"+specPath("AcmeKit"), ""); w.Code != 404 {
		t.Fatal("a pinned pod came from the proxy member", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/pods-reviewed/"+specPath("AcmeKit"), ""); w.Code != 403 {
		t.Fatal("a reviewed group served an unassessed proxy podspec", w.Code, w.Body.String())
	}
}

// Stock CocoaPods installs public pods from the CocoaPods CDN
// (https://cdn.cocoapods.org) through a cratectl proxy: Moya 15.0.0 and the
// Alamofire version its Core subspec selects. The CDN redirects podspecs to
// jsDelivr, which from some networks (GitHub's Linux runners) redirects them
// on to the CocoaPods/Specs repository on raw.githubusercontent.com. Both
// pods' sources are git tags on GitHub, which the proxy
// caches through GitHub's tag archives (redirected to codeload) and serves
// from its own URLs. Only the selected versions' archives are fetched, a
// proxy without pod_git_archives serves the git source unchanged, and a
// local denial of a cached archive stops a fresh install until it is lifted.
func TestCocoaPodsProxyOfThePublicCDNWithStockPod(t *testing.T) {
	if publicJourney(t) {
		return
	}
	pod, ruby, gemHome := podTool(t)
	p, done := newReplicationPair(t, "cocoapods-public-site")
	defer done()
	ctx := context.Background()
	var err error
	// Alamofire's archive is about 3 MB; the harness's store keeps at most 1 MiB.
	if p.s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	// CocoaPods reads the podspec of every version of each pod it resolves,
	// up to 200 requests at once: the server is sized for that burst as the
	// operator guide describes.
	if err := p.s.ConfigureConcurrency(256, 16, 64); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	const proxy = "cdn-public"
	settings := func(archives ...string) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: "https://cdn.cocoapods.org/", Networks: public},
			DownloadSources: []upstream.Config{{URL: "https://cdn.jsdelivr.net/cocoa/", Networks: public},
				{URL: "https://raw.githubusercontent.com/CocoaPods/Specs/", Networks: public}, {URL: "https://github.com/", Networks: public},
				{URL: "https://codeload.github.com/", Networks: public}},
			PodGitArchives: archives, Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}
	}
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: proxy, Format: store.CocoaPodsFormat, Mode: "proxy", Access: "tenant", Settings: settings("https://github.com/")},
		store.Repository{Name: "cdn-public-git", Format: store.CocoaPodsFormat, Mode: "proxy", Access: "tenant", Settings: settings()})
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	source := p.base + "/cocoapods/" + proxy + "/"
	lock, err := e.install(source, p.replicaReader, map[string]string{"Moya": "15.0.0"})
	alamofire := regexp.MustCompile(`(?m)^  - Alamofire \(([0-9.]+)\)`).FindStringSubmatch(lock)
	if err != nil || !strings.Contains(lock, "  - Moya (15.0.0)") || alamofire == nil {
		t.Fatal("pod install of public pods through the proxy", err, lock, podProxyFailures(t, p.s, p.replicaAdmin, proxy, source, lock, &p.replica))
	}
	specPath := func(name, version string) string {
		return "/Specs/" + strings.Join(podspec.Shard(name), "/") + "/" + name + "/" + version + "/" + name + ".podspec.json"
	}
	w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/"+proxy+specPath("Moya", "15.0.0"), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"source":{"http":"`+source+`pods/Moya/15.0.0/Moya-15.0.0.tar.gz","type":"tgz"}`) || strings.Contains(w.Body.String(), `"git":`) {
		t.Fatal("the proxied podspec does not name the proxy's archive", w.Code, w.Body.String())
	}
	// The cache record the failure report reads: a filled podspec is ready.
	if report := podProxyFailures(t, p.s, p.replicaAdmin, proxy, source, source+strings.TrimPrefix(specPath("Moya", "15.0.0"), "/")+" Response", nil); !strings.Contains(report, "cache 200 state=ready upstream_status=200 failure=") {
		t.Fatal("cache record of a filled podspec", report)
	}
	unchanged := mavenHTTP(t, p.s, p.replicaReader, "GET", "/cocoapods/cdn-public-git"+specPath("Moya", "15.0.0"), "")
	var kept struct {
		Source map[string]string `json:"source"`
	}
	if unchanged.Code != 200 || json.Unmarshal(unchanged.Body.Bytes(), &kept) != nil || kept.Source["git"] != "https://github.com/Moya/Moya.git" || kept.Source["tag"] != "15.0.0" || len(kept.Source) != 2 {
		t.Fatal("a proxy without git archives changed the git source", unchanged.Code, kept.Source)
	}
	// Each cached archive is GitHub's own tag archive.
	archives := map[string]string{"Moya": "https://github.com/Moya/Moya/archive/refs/tags/15.0.0.tar.gz",
		"Alamofire": "https://github.com/Alamofire/Alamofire/archive/refs/tags/" + alamofire[1] + ".tar.gz"}
	versions := map[string]string{"Moya": "15.0.0", "Alamofire": alamofire[1]}
	digests := map[string]string{}
	for name, target := range archives {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal("GitHub's archive", name, err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("GitHub's archive", name, response.StatusCode, err)
		}
		path := podspec.Coordinate{Name: name, Version: versions[name]}.ArchivePath()
		cached, err := p.s.DB.Artifact(ctx, p.replica, proxy, path)
		if err != nil || cached.Digest != crypt.Digest(data) {
			t.Fatal("the proxy's archive differs from GitHub's", path, err)
		}
		digests[name] = cached.Digest
	}
	// Podspecs name archives without fetching them: an older Alamofire the
	// requirement admitted was not downloaded.
	if _, err := p.s.DB.Artifact(ctx, p.replica, proxy, podspec.Coordinate{Name: "Alamofire", Version: "5.0.0"}.ArchivePath()); err == nil {
		t.Fatal("the proxy fetched an archive no install selected")
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, proxy, "pods/Moya/15.0.0/Moya-15.0.0.tar.gz", digests["Moya"], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if lock, err := e.install(source, p.replicaReader, map[string]string{"Moya": "15.0.0"}); err == nil {
		t.Fatal("pod installed a denied public archive", lock)
	}
	decide("allowed")
	if lock, err := e.install(source, p.replicaReader, map[string]string{"Moya": "15.0.0"}); err != nil || !strings.Contains(lock, "  - Moya (15.0.0)") {
		t.Fatal("pod install after the denial was lifted", err, lock)
	}
}

// podProxyFailures reports the proxy's cache record for each URL the client
// could not download: its state, the upstream status and the failure class,
// so a failure against a public source names its cause.
func podProxyFailures(t *testing.T, s *Server, admin, repo, source, output string, identity *store.Identity) string {
	t.Helper()
	var report []string
	// Podspecs and indexes are cached under their own paths; archives under
	// the path the client requests.
	cachePath := func(p string) string {
		if parts := strings.Split(p, "/"); len(parts) == 7 && parts[0] == "Specs" && parts[6] == parts[4]+".podspec.json" {
			return store.PodProxySpecPath(podspec.Coordinate{Name: parts[4], Version: parts[5]})
		}
		if index, ok := store.PodProxyIndexPath(p); ok {
			return index
		}
		return p
	}
	for _, m := range regexp.MustCompile(regexp.QuoteMeta(source)+`(\S+) Response`).FindAllStringSubmatch(output, 5) {
		w := mavenHTTP(t, s, admin, "GET", "/api/v1/repositories/"+repo+"/cache?path="+url.QueryEscape(cachePath(m[1])), "")
		var record struct {
			State      string `json:"state"`
			LastStatus int    `json:"last_status"`
			LastError  string `json:"last_error"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &record)
		line := fmt.Sprintf("%s: cache %d state=%s upstream_status=%d failure=%s", m[1], w.Code, record.State, record.LastStatus, record.LastError)
		// An authority failure means the source redirected outside the
		// admitted sources: show where the public CDN sends this path now.
		if record.LastError == "upstream_authority_failure" {
			// The CDN's answer varies between requests and regions: sample it
			// several times and report each distinct chain.
			chains := map[string]int{}
			for range 5 {
				chains[redirectChain("https://cdn.cocoapods.org/"+m[1])]++
			}
			for chain, n := range chains {
				line += fmt.Sprintf(" upstream chain (%d of 5): %s", n, chain)
			}
			// Repeat cratectl's own delivery fetch through the proxy's sources
			// hop by hop, which the cache record keeps only as a class.
			if identity != nil {
				if r, err := s.DB.Repository(context.Background(), *identity, repo); err == nil {
					line += " cratectl delivery now: " + s.deliveryTrace(*identity, r, "https://cdn.cocoapods.org/"+m[1])
				}
			}
		}
		report = append(report, line)
	}
	return strings.Join(report, "; ")
}

// deliveryTrace repeats cratectl's delivery fetch of raw one hop at a time
// through repo's sources and reports each hop: the admitting source, the
// addresses its host resolves to, and the response or refusal.
func (s *Server) deliveryTrace(i store.Identity, repo store.Repository, raw string) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	endpoints, release, err := s.deliverySources(i, repo)
	if err != nil {
		return "sources: " + err.Error()
	}
	defer release()
	var hops []string
	for redirects := 0; ; redirects++ {
		hop := raw
		if u, err := url.Parse(raw); err == nil {
			addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
			hop += fmt.Sprintf(" [resolves %v %v]", addresses, err)
		}
		priorities := []int{}
		for _, endpoint := range endpoints {
			priorities = append(priorities, endpoint.RegistryDeliveryPriority(raw))
		}
		hop += fmt.Sprintf(" [source priorities %v]", priorities)
		response, err := deliveryFetch(ctx, endpoints, raw, nil)
		if err != nil {
			return strings.Join(append(hops, hop+" refused: "+err.Error()), " -> ")
		}
		response.Body.Close()
		hop += fmt.Sprintf(" %d location=%q", response.StatusCode, response.Header.Values("Location"))
		hops = append(hops, hop)
		if !ociDeliveryRedirect(response.StatusCode) {
			return strings.Join(hops, " -> ")
		}
		if raw, err = ociDeliveryLocation(response, redirects, s.OCIDeliveryRedirects, s.OCIDeliveryLimits.URLBytes); err != nil {
			return strings.Join(append(hops, "location refused: "+err.Error()), " -> ")
		}
	}
}

// redirectChain reports up to four hops of a public URL's redirects without
// following them, for failure reports.
func redirectChain(target string) string {
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var hops []string
	for range 4 {
		response, err := client.Get(target)
		if err != nil {
			return strings.Join(append(hops, err.Error()), " -> ")
		}
		response.Body.Close()
		location := response.Header.Get("Location")
		hops = append(hops, fmt.Sprintf("%d %s", response.StatusCode, location))
		if location == "" {
			break
		}
		next, err := response.Request.URL.Parse(location)
		if err != nil {
			break
		}
		target = next.String()
	}
	return strings.Join(hops, " -> ")
}

// cocoaPodsClientImage is the official Ruby 3.4 image (Debian bookworm) that
// runs stock CocoaPods 1.17.0 from a project-owned gem home. CocoaPods
// fetches specs through libcurl, which trusts only the platform's store,
// so journeys that need the operator's CA run it here.
const cocoaPodsClientImage = "docker.io/library/ruby@sha256:8b4e620562223c4b0e97fc2b6c2ba4251c9f932c8c19c9f1c64056970188bd0c"

// The CocoaPods template, copied from the console in stock Chromium, works
// as written once its placeholders are filled: over HTTPS, the template's
// curl lines publish a pod's source archive and then its JSON podspec with
// a writer's header file, and stock CocoaPods installs the pod for a
// Podfile holding the template's source and pod lines, reading a reader's
// token from the netrc entry the template spells out. CocoaPods runs in the
// official Ruby image (as an unprivileged user, as it requires) after the
// operator's CA is installed in the system trust store; the container
// reaches the installation as example.com, which the test certificate
// names. Without that CA the same install is refused before any request
// reaches the server.
func TestClientConfigurationCocoaPodsTemplateWorksWithStockCocoaPods(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("docker is required to run stock CocoaPods with the operator's CA; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	user := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	if out, err := exec.Command(docker, "images", "-q", cocoaPodsClientImage).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		if out, err := exec.Command(docker, "pull", cocoaPodsClientImage).CombinedOutput(); err != nil {
			t.Fatal("docker pull", err, string(out))
		}
	}
	// Stock CocoaPods 1.17.0 for Linux, installed once into a project-owned
	// gem home, as CI installs it for the host.
	gems := filepath.Join(root, ".cache", "cratectl-cocoapods-linux-"+runtime.GOARCH)
	if _, err := os.Stat(filepath.Join(gems, "bin", "pod")); err != nil {
		if err := os.MkdirAll(gems, 0o755); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-cocoapods-install", "--user", user, "-v", gems+":/gems",
			"-e", "GEM_HOME=/gems", "-e", "GEM_PATH=/gems", "-e", "HOME=/tmp", cocoaPodsClientImage,
			"gem", "install", "--no-document", "--quiet", "cocoapods:1.17.0").CombinedOutput(); err != nil {
			t.Fatal("install stock CocoaPods 1.17.0 for Linux", err, string(out))
		}
	}
	p, done := newReplicationPairWith(t, "cocoapods-template-other", true)
	defer done()
	_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
	p.s.PublicURL = "https://example.com:" + port
	const repo = "pods-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.CocoaPodsFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	consume, publish, ok := strings.Cut(template, "\n\n# Publish a pod")
	if !ok {
		t.Fatal("the CocoaPods template lost its publication", template)
	}
	publish = "# Publish a pod" + publish
	var netrc, source, pod string
	for _, line := range strings.Split(consume, "\n") {
		switch {
		case strings.HasPrefix(line, "#   machine "):
			netrc = strings.TrimPrefix(line, "#   ")
		case strings.HasPrefix(line, "source '"):
			source = line
		case strings.HasPrefix(line, "pod '"):
			pod = line
		}
	}
	if netrc == "" || source == "" || pod == "" {
		t.Fatal("the CocoaPods template changed shape", template)
	}
	private := t.TempDir()
	work := filepath.Join(private, "work")
	write := func(name string, body []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil || os.WriteFile(path, body, mode) != nil {
			t.Fatal("write", name, err)
		}
		return path
	}
	// A writer publishes Greeter 1.0.0 with the template's curl lines; the
	// host's curl trusts the CA and resolves example.com to loopback
	// through its own .curlrc.
	greeting := "public let greeting = \"Hello from the CocoaPods template\"\n"
	write("publish/Greeter-1.0.0.tar.gz", podArchive(t, "Greeter", greeting), 0o600)
	// CocoaPods flattens an archive's single top-level directory, so the
	// podspec names its sources from inside it.
	var spec map[string]any
	if err := json.Unmarshal(podSpecJSON("Greeter", "1.0.0", nil), &spec); err != nil {
		t.Fatal(err)
	}
	spec["source_files"] = "Sources/**/*.swift"
	specJSON, _ := json.Marshal(spec)
	write("publish/Greeter.podspec.json", specJSON, 0o600)
	header := write("writer.header", []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0o600)
	write("curl-home/.curlrc", []byte("cacert = \""+p.caFile+"\"\nresolve = \"example.com:"+port+":127.0.0.1\"\n"), 0o600)
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", strings.NewReplacer("NAME-VERSION", "Greeter-1.0.0", "NAME/VERSION", "Greeter/1.0.0", "NAME.podspec.json", "Greeter.podspec.json",
		"/private/path/writer.header", header).Replace(publish))
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "publish"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + filepath.Join(private, "curl-home")}
	if err := cmd.Run(); err != nil {
		t.Fatal("publish with the template's curl lines", err, out.String())
	}
	// A reader's Podfile holds the template's source and pod lines; the
	// reader's netrc holds the entry the template spells out.
	write("work/ca.crt", mustRead(t, p.caFile), 0o644)
	install := func(label string, trusted bool) (string, string, error) {
		t.Helper()
		app := "app-" + label
		write("work/"+app+"/home/.netrc", []byte(strings.ReplaceAll(netrc, "READER_TOKEN", reader)+"\n"), 0o600)
		write("work/"+app+"/Podfile", []byte(source+"\nplatform :ios, '13.0'\ninstall! 'cocoapods', :integrate_targets => false\ntarget 'App' do\n  "+
			strings.NewReplacer("NAME", "Greeter", "VERSION", "1.0").Replace(pod)+"\nend\n"), 0o644)
		script := "setpriv --reuid=" + strconv.Itoa(os.Getuid()) + " --regid=" + strconv.Itoa(os.Getgid()) + " --clear-groups sh -euc '" +
			"ruby -e \"require %q(xcodeproj); p = Xcodeproj::Project.new(%q(App.xcodeproj)); p.new_target(:application, %q(App), :ios, %q(13.0)); p.save\"\n" +
			"/gems/bin/pod install --no-ansi'\n"
		if trusted {
			// CocoaPods copies a pod's files with rsync, which the official
			// image leaves out.
			script = "apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends rsync >/dev/null\n" +
				"cp /work/ca.crt /usr/local/share/ca-certificates/cratectl-operator.crt\nupdate-ca-certificates >/dev/null 2>&1\n" + script
		}
		var out bytes.Buffer
		cmd := exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-cocoapods-template-"+label, "--add-host", "example.com:host-gateway",
			"-v", gems+":/gems:ro", "-v", work+":/work", "-w", "/work/"+app, "-e", "GEM_HOME=/gems", "-e", "GEM_PATH=/gems", "-e", "HOME=/work/"+app+"/home",
			"-e", "LANG=C.UTF-8", "-e", "CP_HOME_DIR=/work/"+app+"/cocoapods", "-e", "COCOAPODS_DISABLE_STATS=true", "-e", "NO_PROXY=*", "-e", "no_proxy=*",
			cocoaPodsClientImage, "sh", "-eu", "-c", script)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return filepath.Join(work, app), out.String(), err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/cocoapods/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, text, err := install("untrusted", false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("CocoaPods sent a request to a server it could not verify", err, reached.Load(), text)
	}
	app, text, err := install("trusted", true)
	if err != nil {
		t.Fatal("pod install through the template", err, text)
	}
	if lock, err := os.ReadFile(filepath.Join(app, "Podfile.lock")); err != nil || !strings.Contains(string(lock), "Greeter (1.0.0)") {
		t.Fatal("the Podfile.lock", err, string(lock), text)
	}
	installed := ""
	filepath.WalkDir(filepath.Join(app, "Pods"), func(name string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && entry.Name() == "Greeter.swift" && string(mustRead(t, name)) == greeting {
			installed = name
		}
		return nil
	})
	if installed == "" {
		t.Fatal("CocoaPods did not install the published source", text)
	}
	t.Log("installed", strings.TrimPrefix(installed, app))
}
