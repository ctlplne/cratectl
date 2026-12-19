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
	"strings"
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
