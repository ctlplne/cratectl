//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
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

// install runs stock pod install for a fresh project against one source and
// returns the Podfile.lock, or the failure output.
func (e *podEnvironment) install(source, token string, pods map[string]string) (string, error) {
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
	generate := exec.Command(e.ruby, "-e", `require "xcodeproj"; p = Xcodeproj::Project.new(ARGV[0]); p.new_target(:application, "App", :ios, "13.0"); p.save`, filepath.Join(dir, "App.xcodeproj"))
	generate.Env = []string{"GEM_HOME=" + e.gemHome, "PATH=/usr/bin:/bin", "HOME=" + home}
	if out, err := generate.CombinedOutput(); err != nil {
		e.t.Fatal("xcodeproj", err, string(out))
	}
	var podfile strings.Builder
	podfile.WriteString("source '" + source + "'\nplatform :ios, '13.0'\ninstall! 'cocoapods', :integrate_targets => false\ntarget 'App' do\n")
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
	grant(true, "pod-regrant")
	// Search: readers find pods; a denied pod is hidden.
	p.deny("private-pods", "pods/AcmeHidden/1.0.0/AcmeHidden.podspec.json", crypt.Digest(podSpecJSON("AcmeHidden", "1.0.0", nil)))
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
}
