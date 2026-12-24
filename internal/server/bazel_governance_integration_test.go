//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"ctlplne.dev/cratectl/internal/bazelreg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// bazelFixture is a registry, its stock clients and the greet@1.0.0 module.
type bazelFixture struct {
	t                          *testing.T
	p                          *replicationPair
	repo, registry, private    string
	curl, bazel, root, archive string
	greet                      []byte
	builds                     int
	// module, version and file name the dependency a build uses; greet's
	// greeting.txt at 1.0.0 by default.
	module, version, file string
	// repositoryCache overrides the fixture's own repository cache.
	repositoryCache string
}

func newBazelFixture(t *testing.T, p *replicationPair, repo string, access string) *bazelFixture {
	t.Helper()
	f := newUnpublishedBazelFixture(t, p, repo, access)
	if code, _ := f.request(p.sourceOwner, "PUT", f.registry+f.archive, f.greet); code != "201" {
		t.Fatal("publish", code)
	}
	return f
}

// newUnpublishedBazelFixture prepares the fixture without publishing greet.
func newUnpublishedBazelFixture(t *testing.T, p *replicationPair, repo string, access string) *bazelFixture {
	t.Helper()
	// An empty access means the caller created the repository.
	if access != "" {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.BazelFormat, Mode: "hosted", Access: access})
	}
	f := newBazelClients(t, p.base+"/bazel/"+repo+"/")
	f.p, f.repo = p, repo
	return f
}

// newBazelClients finds stock curl and Bazel for a registry at the given
// address, with the unpublished greet@1.0.0 module.
func newBazelClients(t *testing.T, registry string) *bazelFixture {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bazel, err := exec.LookPath("bazelisk")
	if err != nil {
		if _, statErr := os.Stat(filepath.Join(root, ".cache/bin/bazelisk")); statErr == nil {
			bazel, err = filepath.Join(root, ".cache/bin/bazelisk"), nil
		} else if bazel, err = exec.LookPath("bazel"); err != nil {
			t.Fatal("stock bazel or bazelisk is required; integration never silently skips", err)
		}
	}
	f := &bazelFixture{t: t, registry: registry, private: t.TempDir(), curl: curl, bazel: bazel, root: root,
		archive: "archives/greet/1.0.0/greet-1.0.0.tar.gz"}
	f.greet = bazelModuleArchive(t, "greet-1.0.0", map[string]string{
		"MODULE.bazel": "module(name = \"greet\", version = \"1.0.0\")\n",
		"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
		"greeting.txt": "Hello from a governed Bazel registry\n",
	})
	return f
}

// request runs stock curl and returns the status and body.
func (f *bazelFixture) request(token, method, target string, body []byte) (string, string) {
	f.t.Helper()
	args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--request", method}
	if token != "" {
		header := filepath.Join(f.private, token[:8]+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			f.t.Fatal(err)
		}
		args = append(args, "--header", "@"+header)
	}
	if body != nil {
		file := filepath.Join(f.private, "upload.bin")
		if err := os.WriteFile(file, body, 0600); err != nil {
			f.t.Fatal(err)
		}
		args = append(args, "--upload-file", file)
	}
	var out bytes.Buffer
	cmd := exec.Command(f.curl, append(args, target)...)
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil {
		f.t.Fatal("curl", err)
	}
	text := out.String()
	n := strings.LastIndexByte(text, '\n')
	return text[n+1:], text[:n]
}

// build runs stock Bazel against the registry as token and returns the
// built file, or Bazel's output when it fails.
func (f *bazelFixture) build(token string) (string, error) {
	f.t.Helper()
	f.builds++
	dir := filepath.Join(f.private, "consumer-"+strconv.Itoa(f.builds))
	helper := filepath.Join(f.private, "helper-"+strconv.Itoa(f.builds))
	tokenFile := helper + ".token"
	if err := os.MkdirAll(dir, 0700); err != nil {
		f.t.Fatal(err)
	}
	module, version, file := "greet", "1.0.0", "greeting.txt"
	if f.module != "" {
		module, version, file = f.module, f.version, f.file
	}
	for name, body := range map[string]string{
		"MODULE.bazel": "module(name = \"consumer\")\nbazel_dep(name = \"" + module + "\", version = \"" + version + "\")\n",
		"BUILD.bazel":  "genrule(name = \"out\", srcs = [\"@" + module + "//:" + file + "\"], outs = [\"out.txt\"], cmd = \"cp $< $@\")\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil || os.WriteFile(helper, []byte("#!/bin/sh\ncat >/dev/null\nprintf '{\"headers\":{\"Authorization\":[\"Bearer %s\"]}}' \"$(cat '"+tokenFile+"')\"\n"), 0700) != nil {
		f.t.Fatal("credential helper", err)
	}
	outputRoot := filepath.Join(f.private, "bazel-out-"+strconv.Itoa(f.builds))
	var out bytes.Buffer
	cmd := exec.Command(f.bazel, "--batch", "--output_user_root="+outputRoot, "build", "//:out", "--lockfile_mode=off",
		"--registry="+f.registry, "--registry=https://bcr.bazel.build/", "--repository_cache="+f.cache(),
		"--credential_helper=127.0.0.1="+helper)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(f.bazel) + ":/usr/bin:/bin", "HOME=" + f.private, "TMPDIR=" + f.private,
		"BAZELISK_HOME=" + filepath.Join(f.root, ".cache/cratectl-bazelisk"), "USE_BAZEL_VERSION=9.3.3"}
	err := cmd.Run()
	var result []byte
	if err == nil {
		result, err = os.ReadFile(filepath.Join(dir, "bazel-bin", "out.txt"))
	}
	_ = exec.Command("chmod", "-R", "u+w", outputRoot).Run()
	if err != nil {
		return out.String(), err
	}
	return string(result), nil
}

func (f *bazelFixture) cache() string {
	if f.repositoryCache != "" {
		return f.repositoryCache
	}
	// Each fixture starts with an empty cache, so its first build fetches
	// every archive from cratectl rather than reusing one verified earlier.
	return filepath.Join(f.private, "repository-cache")
}

const bazelGreeting = "Hello from a governed Bazel registry\n"

// A restricted Bazel registry serves stock Bazel only with a current grant:
// anonymous, ungranted and unknown credentials are refused, a granted reader
// cannot publish, revoking the grant refuses the next build until it is
// restored, revoking the credential refuses it for good, and another tenant's
// registry of the same name holds only its own module.
func TestBazelRegistryAuthorizationWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-authz-other")
	defer done()
	f := newBazelFixture(t, p, "bzlprivate", "restricted")
	granted, ungranted := provisionReader(t, p, "bazel-granted"), provisionReader(t, p, "bazel-ungranted")
	grant := func(read bool, key string) {
		t.Helper()
		if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+f.repo+"/grants", map[string]any{"actor": "bazel-granted", "read": read}, key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "bazel-grant-read")
	if got, err := f.build(granted); err != nil || got != bazelGreeting {
		t.Fatal("granted build", err, got)
	}
	for name, token := range map[string]string{"anonymous": "", "ungranted": ungranted, "unknown": strings.Repeat("A", 43)} {
		if code, _ := f.request(token, "GET", f.registry+"modules/greet/metadata.json", nil); code == "200" {
			t.Fatal(name+" read the registry", code)
		}
	}
	if code, _ := f.request(granted, "PUT", f.registry+"archives/greet/1.1.0/greet-1.1.0.tar.gz", f.greet); code != "403" {
		t.Fatal("a reader published", code)
	}
	grant(false, "bazel-grant-revoke")
	if out, err := f.build(granted); err == nil {
		t.Fatal("built after the grant was revoked", out)
	}
	grant(true, "bazel-grant-restore")
	if got, err := f.build(granted); err != nil || got != bazelGreeting {
		t.Fatal("build after the grant was restored", err, got)
	}
	// Revoking the credential itself stops stock Bazel at once, whatever
	// its grant.
	if err := store.Revoke(context.Background(), p.ownerDSN, granted); err != nil {
		t.Fatal(err)
	}
	if out, err := f.build(granted); err == nil {
		t.Fatal("built with a revoked credential", out)
	}
	// Another tenant's registry with the same name holds only its own module.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: f.repo, Format: store.BazelFormat, Mode: "hosted", Access: "tenant"})
	if code, body := f.request(p.replicaReader, "GET", f.registry+"modules/greet/metadata.json", nil); code != "404" {
		t.Fatal("another tenant saw this tenant's module", code, body)
	}
}

// Bazel has no search command, so modules are searched through the
// management API with stock curl; denied archives are hidden from readers.
func TestBazelRegistrySearchWithCurl(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-search-other")
	defer done()
	f := newBazelFixture(t, p, "bzlsearch", "tenant")
	reader := provisionReader(t, p, "bazel-search-reader")
	other := bazelModuleArchive(t, "rules_owned-2.0.0", map[string]string{"MODULE.bazel": "module(name = \"rules_owned\", version = \"2.0.0\")\n"})
	if code, _ := f.request(p.sourceOwner, "PUT", f.registry+"archives/rules_owned/2.0.0/rules_owned-2.0.0.tar.gz", other); code != "201" {
		t.Fatal("publish rules_owned", code)
	}
	search := func(query string) []string {
		t.Helper()
		code, body := f.request(reader, "GET", p.base+"/api/v1/repositories/"+f.repo+"/artifacts?metadata=omit&q="+url.QueryEscape(query), nil)
		var page struct {
			Items []store.Artifact `json:"items"`
		}
		if code != "200" || json.Unmarshal([]byte(body), &page) != nil {
			t.Fatal("search", query, code, body)
		}
		paths := []string{}
		for _, a := range page.Items {
			paths = append(paths, a.Path)
		}
		return paths
	}
	if got := search("GREET"); len(got) != 1 || got[0] != f.archive {
		t.Fatal("search by module name", got)
	}
	if got := search("archives/"); len(got) != 2 {
		t.Fatal("search every archive", got)
	}
	p.deny(f.repo, f.archive, crypt.Digest(f.greet))
	if got := search("greet"); len(got) != 0 {
		t.Fatal("a denied archive was found by a reader", got)
	}
}

// Retiring a module's archive removes the version from stock Bazel's view;
// restoring needs the retained bytes and returns the version. A keep-one
// retention policy leaves only the newest version until a restore.
func TestBazelRegistryLifecycleWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-life-other")
	defer done()
	f := newBazelFixture(t, p, "bzllife", "tenant")
	ctx := context.Background()
	if got, err := f.build(p.sourceOwner); err != nil || got != bazelGreeting {
		t.Fatal("build before retirement", err, got)
	}
	state, err := p.s.DB.ArtifactState(ctx, p.source, f.repo, f.archive)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v1/repositories/" + f.repo + "/artifacts/lifecycle"
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: f.archive, Digest: crypt.Digest(f.greet), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the owned fixture module"}
	if w := api("PUT", endpoint, input, "bazel-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if code, _ := f.request(p.sourceOwner, "GET", f.registry+"modules/greet/metadata.json", nil); code != "404" {
		t.Fatal("a retired module is still listed", code)
	}
	if code, _ := f.request(p.sourceOwner, "PUT", f.registry+f.archive, f.greet); code == "201" {
		t.Fatal("republished a retired version", code)
	}
	if out, err := f.build(p.sourceOwner); err == nil {
		t.Fatal("built a retired module", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, f.repo, f.archive)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the verified fixture module"
	file, err := p.s.Blobs.Open(p.source.Tenant, input.Digest)
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	_ = file.Close()
	if err := os.Rename(name, name+".cratectl-owned-unavailable"); err != nil {
		t.Fatal(err)
	}
	w := api("PUT", endpoint, input, "bazel-restore")
	if err := os.Rename(name+".cratectl-owned-unavailable", name); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 {
		t.Fatal("restore without retained bytes", w.Code, w.Body.String())
	}
	if w := api("PUT", endpoint, input, "bazel-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if got, err := f.build(p.sourceOwner); err != nil || got != bazelGreeting {
		t.Fatal("build after restoration", err, got)
	}
	// Retention keeps each module's newest version (ADR 0204): older
	// versions leave metadata.json, and stock Bazel cannot build against
	// them, until one is restored.
	for _, v := range []string{"1.1.0", "2.0.0"} {
		archive := bazelModuleArchive(t, "greet-"+v, map[string]string{
			"MODULE.bazel": "module(name = \"greet\", version = \"" + v + "\")\n",
			"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
			"greeting.txt": "Hello from greet " + v + "\n",
		})
		if code, _ := f.request(p.sourceOwner, "PUT", f.registry+"archives/greet/"+v+"/greet-"+v+".tar.gz", archive); code != "201" {
			t.Fatal("publish", v, code)
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, f.repo, 1)
	if progress["retired"] != int64(2) || items["archives/greet/2.0.0/greet-2.0.0.tar.gz"].Status != "newest" || items["archives/greet/1.1.0/greet-1.1.0.tar.gz"].Status != "eligible" {
		t.Fatal("module retention", progress, items)
	}
	if code, body := f.request(p.sourceOwner, "GET", f.registry+"modules/greet/metadata.json", nil); code != "200" || !strings.Contains(body, `"2.0.0"`) || strings.Contains(body, `"1.1.0"`) || strings.Contains(body, `"1.0.0"`) {
		t.Fatal("metadata after retention", code, body)
	}
	f.module, f.version, f.file = "greet", "1.1.0", "greeting.txt"
	if out, err := f.build(p.sourceOwner); err == nil {
		t.Fatal("built against a retired version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, f.repo, items["archives/greet/1.1.0/greet-1.1.0.tar.gz"])
	if got, err := f.build(p.sourceOwner); err != nil || got != "Hello from greet 1.1.0\n" {
		t.Fatal("build after a retired version was restored", err, got)
	}
}

// A replica in another tenant pulls a module's archive, inspecting it
// itself, and stock Bazel builds against the replica; a source denial
// withdraws the version so a fresh build fails.
func TestReplicationPullsBazelModulesWithStockBazel(t *testing.T) { replicationBazelJourney(t, false) }

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsBazelModulesWithStockBazel(t *testing.T) {
	replicationBazelJourney(t, true)
}

func replicationBazelJourney(t *testing.T, installations bool) {
	p, done := newReplicationPairOn(t, "bazel-replica", false, installations)
	defer done()
	const repo = "bzlrepl"
	p.repositories(repo, store.BazelFormat)
	source := newBazelFixture(t, p, repo, "")
	if got := p.replicate(repo); got["copied"] != 1 {
		t.Fatal("first pass", got)
	}
	replica := *source
	replica.registry = p.rbase + "/bazel/" + repo + "/"
	if got, err := replica.build(p.replicaReader); err != nil || got != bazelGreeting {
		t.Fatal("build against the replica", err, got)
	}
	if code, _ := replica.request(p.replicaAdmin, "PUT", replica.registry+"archives/greet/1.1.0/greet-1.1.0.tar.gz", source.greet); code != "405" {
		t.Fatal("the replica accepted a publication", code)
	}
	p.deny(repo, source.archive, crypt.Digest(source.greet))
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := replica.build(p.replicaReader); err == nil {
		t.Fatal("built a module withdrawn at the source", out)
	}
}

// Two members both publish greet@1.0.0 with different bytes, and the second
// also publishes rules_owned. Stock Bazel builds through the group with
// greet from the first member and rules_owned from the second; a denial in
// the owning member never falls through to the lower member's greet, and the
// group refuses publication.
func TestBazelGroupServesEachModuleFromItsOwnerWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-group-other")
	defer done()
	first := newBazelFixture(t, p, "bzl-a", "tenant")
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bzl-b", Format: store.BazelFormat, Mode: "hosted", Access: "tenant"})
	lower := bazelModuleArchive(t, "greet-1.0.0", map[string]string{
		"MODULE.bazel": "module(name = \"greet\", version = \"1.0.0\")\n",
		"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
		"greeting.txt": "Hello from the lower member\n",
	})
	owned := bazelModuleArchive(t, "rules_owned-2.0.0", map[string]string{
		"MODULE.bazel": "module(name = \"rules_owned\", version = \"2.0.0\")\n",
		"BUILD.bazel":  "exports_files([\"owned.txt\"])\n",
		"owned.txt":    "Owned by the second member\n",
	})
	memberB := p.base + "/bazel/bzl-b/"
	if code, _ := first.request(p.sourceOwner, "PUT", memberB+first.archive, lower); code != "201" {
		t.Fatal("publish lower greet", code)
	}
	if code, _ := first.request(p.sourceOwner, "PUT", memberB+"archives/rules_owned/2.0.0/rules_owned-2.0.0.tar.gz", owned); code != "201" {
		t.Fatal("publish rules_owned", code)
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bzl-group", Format: store.BazelFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"bzl-a", "bzl-b"}}})
	group := *first
	group.registry = p.base + "/bazel/bzl-group/"
	if got, err := group.build(p.sourceOwner); err != nil || got != bazelGreeting {
		t.Fatal("greet through the group", err, got)
	}
	group.module, group.version, group.file = "rules_owned", "2.0.0", "owned.txt"
	if got, err := group.build(p.sourceOwner); err != nil || got != "Owned by the second member\n" {
		t.Fatal("rules_owned through the group", err, got)
	}
	if code, _ := group.request(p.sourceOwner, "PUT", group.registry+"archives/greet/9.0.0/greet-9.0.0.tar.gz", lower); code != "405" {
		t.Fatal("the group accepted a publication", code)
	}
	p.deny("bzl-a", first.archive, crypt.Digest(first.greet))
	for _, file := range []string{"modules/greet/metadata.json", "modules/greet/1.0.0/source.json", "modules/greet/1.0.0/MODULE.bazel", first.archive} {
		if code, body := group.request(p.sourceOwner, "GET", group.registry+file, nil); code == "200" {
			t.Fatal("the group fell through to the lower member", file, body)
		}
	}
}

// A proxy in another tenant serves a hosted registry: it validates the
// upstream's registry files, rewrites source.json to its own digest-pinned
// archive locator, and stock Bazel builds through it with the module's exact
// file. A locator naming another digest is refused, the proxy refuses
// publication, and a denial of the proxied archive makes a fresh build fail.
func TestBazelProxyServesVerifiedUpstreamModulesWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-proxy-site")
	defer done()
	source := newBazelFixture(t, p, "bzlsrc", "tenant")
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "bzl-proxy", Format: store.BazelFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: source.registry, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-bazel"},
			Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1}}})
	proxy := *source
	proxy.registry = p.base + "/bazel/bzl-proxy/"
	// A fresh repository cache makes Bazel fetch the archive through the proxy.
	proxy.repositoryCache = filepath.Join(proxy.private, "proxy-repository-cache")
	if got, err := proxy.build(p.replicaReader); err != nil || got != bazelGreeting {
		t.Fatal("build through the proxy", err, got)
	}
	code, body := proxy.request(p.replicaReader, "GET", proxy.registry+"modules/greet/1.0.0/source.json", nil)
	var served bazelreg.Source
	if code != "200" || json.Unmarshal([]byte(body), &served) != nil {
		t.Fatal("source.json", code, body)
	}
	digest := crypt.Digest(source.greet)
	locator := store.BazelProxyArchivePath(bazelreg.Coordinate{Name: "greet", Version: "1.0.0"}, digest, "greet-1.0.0.tar.gz")
	if served.URL != proxy.registry+locator || served.StripPrefix != "greet-1.0.0" {
		t.Fatal("source.json is not pinned to the proxy", served)
	}
	if code, _ := proxy.request(p.replicaReader, "GET", proxy.registry+store.BazelProxyArchivePath(bazelreg.Coordinate{Name: "greet", Version: "1.0.0"}, strings.Repeat("0", 64), "greet-1.0.0.tar.gz"), nil); code == "200" {
		t.Fatal("served a locator source.json does not name", code)
	}
	if code, _ := proxy.request(p.replicaAdmin, "PUT", proxy.registry+source.archive, source.greet); code != "405" {
		t.Fatal("the proxy accepted a publication", code)
	}
	// A proxy that keeps nothing fresh builds from revalidated registry
	// files, and with its source offline from its stale window; each build
	// starts from an empty repository cache.
	builds := 0
	staleWindowCheck(t, p, "bzl-proxy", func(name string) {
		builds++
		unfresh := proxy
		unfresh.registry = p.base + "/bazel/" + name + "/"
		unfresh.repositoryCache = filepath.Join(proxy.private, name+"-repository-cache-"+strconv.Itoa(builds))
		if got, err := unfresh.build(p.replicaReader); err != nil || got != bazelGreeting {
			t.Fatal("build through a never-fresh proxy", name, err, got)
		}
	})
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "bzl-proxy", store.BazelProxyPrefix+locator, digest, "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := proxy.request(p.replicaReader, "GET", proxy.registry+locator, nil); code == "200" {
		t.Fatal("served a denied proxied archive", code)
	}
	// Bazel reuses archives it verified; a fresh repository cache must fetch.
	proxy.repositoryCache = filepath.Join(proxy.private, "post-denial-repository-cache")
	if out, err := proxy.build(p.replicaReader); err == nil {
		t.Fatal("built a denied proxied archive", out)
	}
}

// A Bazel group may list proxy members. A module no hosted member holds is
// served through the group from the first proxy member offering it:
// source.json names the group's digest-pinned locator, stock Bazel builds
// with it, and the proxy's denial applies through the group. A module a
// hosted member holds is served from that member whatever the order.
func TestBazelGroupWithProxyMemberWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-mixed-site")
	defer done()
	source := newBazelFixture(t, p, "bzlsrc-mix", "tenant")
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: "bzl-proxy", Format: store.BazelFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: source.registry, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-bazel"},
				Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1}}},
		store.Repository{Name: "bzl-local", Format: store.BazelFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "bzl-mix", Format: store.BazelFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"bzl-proxy", "bzl-local"}}})
	group := *source
	group.registry = p.base + "/bazel/bzl-mix/"
	group.repositoryCache = filepath.Join(group.private, "mixed-repository-cache")
	// greet is held only upstream: it comes through the proxy member.
	if got, err := group.build(p.replicaReader); err != nil || got != bazelGreeting {
		t.Fatal("greet through the group's proxy member", err, got)
	}
	code, body := group.request(p.replicaReader, "GET", group.registry+"modules/greet/1.0.0/source.json", nil)
	var served bazelreg.Source
	digest := crypt.Digest(source.greet)
	locator := store.BazelProxyArchivePath(bazelreg.Coordinate{Name: "greet", Version: "1.0.0"}, digest, "greet-1.0.0.tar.gz")
	if code != "200" || json.Unmarshal([]byte(body), &served) != nil || served.URL != group.registry+locator {
		t.Fatal("source.json through the group is not pinned to the group", code, body)
	}
	// A module a hosted member holds comes from it, although the proxy is
	// listed first.
	owned := bazelModuleArchive(t, "rules_local-3.0.0", map[string]string{
		"MODULE.bazel": "module(name = \"rules_local\", version = \"3.0.0\")\n",
		"BUILD.bazel":  "exports_files([\"local.txt\"])\n",
		"local.txt":    "Held by the hosted member\n",
	})
	if code, _ := group.request(p.replicaAdmin, "PUT", p.base+"/bazel/bzl-local/archives/rules_local/3.0.0/rules_local-3.0.0.tar.gz", owned); code != "201" {
		t.Fatal("publish rules_local", code)
	}
	local := group
	local.module, local.version, local.file = "rules_local", "3.0.0", "local.txt"
	if got, err := local.build(p.replicaReader); err != nil || got != "Held by the hosted member\n" {
		t.Fatal("rules_local through the group", err, got)
	}
	if code, body := group.request(p.replicaReader, "GET", group.registry+"modules/rules_local/3.0.0/source.json", nil); code != "200" || !strings.Contains(body, "archives/rules_local/3.0.0/rules_local-3.0.0.tar.gz") {
		t.Fatal("the hosted module's source.json", code, body)
	}
	// A namespace owner pinning a module to the hosted member confines it
	// there: the group never falls through to the proxy for it.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "bzl-pinned", Format: store.BazelFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"bzl-proxy", "bzl-local"}, NamespaceOwners: map[string]string{"archives/greet/": "bzl-local"}}})
	for _, route := range []string{"modules/greet/metadata.json", "modules/greet/1.0.0/source.json", locator} {
		if code, body := group.request(p.replicaReader, "GET", p.base+"/bazel/bzl-pinned/"+route, nil); code == "200" {
			t.Fatal("a module pinned to the hosted member came through the proxy", route, code, body)
		}
	}
	// The proxy member's denial applies through the group.
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "bzl-proxy", store.BazelProxyPrefix+locator, digest, "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := group.request(p.replicaReader, "GET", group.registry+locator, nil); code == "200" {
		t.Fatal("the group served an archive its proxy member denied", code)
	}
}

// A Bazel proxy of a registry whose source.json names patches, an overlay
// and an archive URL that redirects, as GitHub release downloads do, to a
// signed URL on another host: the proxy verifies and serves the patch and
// overlay, follows the redirect only to a configured download source that
// allows signed queries, and stock Bazel builds the patched, overlaid
// module. Without that permission the archive is never fetched.
func TestBazelProxyAppliesPatchesAndOverlaysFromARedirectingRegistry(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-patch-site")
	defer done()
	fixture := newBazelFixture(t, p, "bzlsrc-patch", "tenant")
	integrity := func(data []byte) string {
		sum, err := hex.DecodeString(crypt.Digest(data))
		if err != nil {
			t.Fatal(err)
		}
		return "sha256-" + base64.StdEncoding.EncodeToString(sum)
	}
	module := []byte("module(name = \"greet\", version = \"2.0.0\")\n")
	archive := bazelModuleArchive(t, "greet-2.0.0", map[string]string{"MODULE.bazel": string(module), "greeting.txt": "Hello from upstream\n"})
	patch := []byte("--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-Hello from upstream\n+Hello, patched and overlaid\n")
	overlay := []byte("exports_files([\"greeting.txt\"])\n")
	source, err := json.Marshal(map[string]any{"url": p.base + "/archive-host/greet-2.0.0.tar.gz", "integrity": integrity(archive), "strip_prefix": "greet-2.0.0",
		"patches": map[string]string{"greeting.patch": integrity(patch)}, "patch_strip": 1, "overlay": map[string]string{"BUILD.bazel": integrity(overlay)}})
	if err != nil {
		t.Fatal(err)
	}
	registry := map[string][]byte{
		"bazel_registry.json":                        []byte("{}\n"),
		"modules/greet/metadata.json":                []byte(`{"homepage":"","maintainers":[],"versions":["2.0.0"],"yanked_versions":{}}` + "\n"),
		"modules/greet/2.0.0/MODULE.bazel":           module,
		"modules/greet/2.0.0/source.json":            source,
		"modules/greet/2.0.0/patches/greeting.patch": patch,
		"modules/greet/2.0.0/overlay/BUILD.bazel":    overlay,
	}
	var redirected, signed atomic.Int64
	intercept := func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case strings.HasPrefix(r.URL.Path, "/bcr/"):
			body, ok := registry[strings.TrimPrefix(r.URL.Path, "/bcr/")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return true
			}
			w.Header().Set("Cache-Control", "max-age=60")
			_, _ = w.Write(body)
		case r.URL.Path == "/archive-host/greet-2.0.0.tar.gz":
			redirected.Add(1)
			http.Redirect(w, r, p.base+"/signed-host/greet-2.0.0.tar.gz?X-Signature=cratectl-test&X-Expires=60", http.StatusFound)
		case r.URL.Path == "/signed-host/greet-2.0.0.tar.gz":
			if r.URL.RawQuery != "X-Signature=cratectl-test&X-Expires=60" {
				w.WriteHeader(http.StatusForbidden)
				return true
			}
			signed.Add(1)
			_, _ = w.Write(archive)
		default:
			return false
		}
		return true
	}
	p.intercept.Store(&intercept)
	defer p.intercept.Store(nil)
	proxy := func(name string, allowSigned bool) {
		mavenRepositories(t, p.s, p.replica, store.Repository{Name: name, Format: store.BazelFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/bcr/", Networks: p.s.PrivateUpstreamNetworks},
				DownloadSources: []upstream.Config{{URL: p.base + "/archive-host/", Networks: p.s.PrivateUpstreamNetworks},
					{URL: p.base + "/signed-host/", Networks: p.s.PrivateUpstreamNetworks, AllowSignedQuery: allowSigned}},
				Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1}}})
	}
	proxy("bzl-patched", true)
	proxy("bzl-unsigned", false)
	build := func(name string) (string, error) {
		consumer := *fixture
		consumer.registry = p.base + "/bazel/" + name + "/"
		consumer.module, consumer.version, consumer.file = "greet", "2.0.0", "greeting.txt"
		consumer.repositoryCache = filepath.Join(fixture.private, name+"-repository-cache")
		return consumer.build(p.replicaReader)
	}
	if got, err := build("bzl-patched"); err != nil || got != "Hello, patched and overlaid\n" {
		t.Fatal("build through the proxy with a patch and an overlay", err, got)
	}
	if redirected.Load() == 0 || signed.Load() != 1 {
		t.Fatal("the proxy did not follow the archive redirect to the signed source once", redirected.Load(), signed.Load())
	}
	code, body := fixture.request(p.replicaReader, "GET", p.base+"/bazel/bzl-patched/modules/greet/2.0.0/source.json", nil)
	var served bazelreg.Source
	if code != "200" || json.Unmarshal([]byte(body), &served) != nil || served.Patches["greeting.patch"] != integrity(patch) ||
		served.Overlay["BUILD.bazel"] != integrity(overlay) || strings.Contains(served.URL, "archive-host") {
		t.Fatal("the proxy's source.json", code, body)
	}
	for _, file := range []string{"modules/greet/2.0.0/patches/greeting.patch", "modules/greet/2.0.0/overlay/BUILD.bazel"} {
		if code, got := fixture.request(p.replicaReader, "GET", p.base+"/bazel/bzl-patched/"+file, nil); code != "200" || got != string(registry[file]) {
			t.Fatal("the proxy served other bytes for", file, code)
		}
	}
	// A download source that does not allow signed queries never fetches the
	// redirected archive.
	if out, err := build("bzl-unsigned"); err == nil {
		t.Fatal("built through a redirect to a source that refuses signed queries", out)
	}
	if signed.Load() != 1 {
		t.Fatal("the unsigned proxy fetched the signed URL", signed.Load())
	}
}

// A Bazel proxy of the public Bazel Central Registry: stock Bazel resolves
// its whole module graph through the proxy and builds with bazel_skylib, whose
// archive is a GitHub release download that redirects to a signed URL on
// another GitHub host, a configured download source. The proxy pins the
// archive at the registry's SHA-256, and a local denial of it stops a build
// with a fresh repository cache until it is lifted.
func TestBazelProxyOfTheBazelCentralRegistryWithStockBazel(t *testing.T) {
	if publicJourney(t) {
		return
	}
	p, done := newReplicationPair(t, "bazel-bcr-site")
	defer done()
	fixture := newBazelFixture(t, p, "bzlsrc-bcr", "tenant")
	public := []string{"0.0.0.0/0", "::/0"}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "bcr", Format: store.BazelFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://bcr.bazel.build/", Networks: public},
			DownloadSources: []upstream.Config{{URL: "https://github.com/", Networks: public}, {URL: "https://codeload.github.com/", Networks: public},
				{URL: "https://release-assets.githubusercontent.com/", Networks: public, AllowSignedQuery: true},
				{URL: "https://objects.githubusercontent.com/", Networks: public, AllowSignedQuery: true}},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	consumer := *fixture
	consumer.registry = p.base + "/bazel/bcr/"
	// Bazel 9.3.3's own module graph selects bazel_skylib 1.8.2, so depend on
	// exactly that version.
	consumer.module, consumer.version, consumer.file = "bazel_skylib", "1.8.2", "LICENSE"
	consumer.repositoryCache = filepath.Join(fixture.private, "bcr-repository-cache")
	got, err := consumer.build(p.replicaReader)
	if err != nil || !strings.Contains(got, "Apache License") {
		t.Fatal("build through a proxy of the Bazel Central Registry", err, got)
	}
	code, body := fixture.request(p.replicaReader, "GET", consumer.registry+"modules/bazel_skylib/1.8.2/source.json", nil)
	var served bazelreg.Source
	if code != "200" || json.Unmarshal([]byte(body), &served) != nil || !strings.HasPrefix(served.URL, consumer.registry+"archives/bazel_skylib/1.8.2/sha256/") {
		t.Fatal("the proxy's source.json for bazel_skylib", code, body)
	}
	sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(served.Integrity, "sha256-"))
	if err != nil || len(sum) != 32 {
		t.Fatal("integrity", served.Integrity, err)
	}
	digest := hex.EncodeToString(sum)
	locator := strings.TrimPrefix(served.URL, consumer.registry)
	if want := store.BazelProxyArchivePath(bazelreg.Coordinate{Name: "bazel_skylib", Version: "1.8.2"}, digest, "bazel-skylib-1.8.2.tar.gz"); locator != want {
		t.Fatal("the proxy's locator does not pin the registry's digest", locator, want)
	}
	ctx := context.Background()
	if cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, "bcr", store.BazelProxyPrefix+locator); err != nil || cached.Digest != digest {
		artifacts, _ := p.s.DB.Artifacts(ctx, p.replica, "bcr", store.BazelProxyPrefix+"archives/", true)
		var held []string
		for _, a := range artifacts {
			held = append(held, a.Path)
		}
		t.Fatal("the proxy did not cache the release archive at the registry's digest", locator, err, held)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, "bcr", store.BazelProxyPrefix+locator, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	consumer.repositoryCache = filepath.Join(fixture.private, "bcr-denied-repository-cache")
	if out, err := consumer.build(p.replicaReader); err == nil {
		t.Fatal("built with a denied archive", out)
	}
	decide("allowed")
	consumer.repositoryCache = filepath.Join(fixture.private, "bcr-allowed-repository-cache")
	if got, err := consumer.build(p.replicaReader); err != nil || !strings.Contains(got, "Apache License") {
		t.Fatal("build after the denial was lifted", err, got)
	}
}

// The Bazel template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, the template's curl
// publishes a module version with a writer's header file, and stock Bazel
// (bazelisk running Bazel 9.3.3) builds a consumer of it with the
// template's bazel build line, reading a reader's token through the
// credential helper the template spells out. Bazel's JVM trusts the
// operator's CA through the standard trust store properties in the user's
// .bazelrc; without that CA the same build is refused before any request
// reaches the server.
func TestClientConfigurationBazelTemplateWorksWithStockBazel(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bazelisk, err := exec.LookPath("bazelisk")
	if err != nil {
		if _, statErr := os.Stat(filepath.Join(root, ".cache/bin/bazelisk")); statErr == nil {
			bazelisk, err = filepath.Join(root, ".cache/bin/bazelisk"), nil
		} else if bazelisk, err = exec.LookPath("bazel"); err != nil {
			t.Fatal("stock bazel or bazelisk is required; integration never silently skips", err)
		}
	}
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/keytool")); err != nil {
		t.Fatal("pinned JDK 21 is required for its trust store tools; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "bazel-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "bazel-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.BazelFormat, Mode: "hosted", Access: "tenant"})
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
	consume, publish, ok := strings.Cut(template, "\n\n# Publish a module version")
	if !ok {
		t.Fatal("the Bazel template lost its publication", template)
	}
	publish = "# Publish a module version" + publish
	var helperLines []string
	command, inHelper := "", false
	for _, line := range strings.Split(consume, "\n") {
		switch {
		case strings.HasSuffix(line, "(chmod 700):"):
			inHelper = true
		case inHelper && strings.HasPrefix(line, "#   "):
			helperLines = append(helperLines, strings.TrimPrefix(line, "#   "))
		case strings.HasPrefix(line, "bazel build ") || strings.HasPrefix(line, "  --"):
			inHelper = false
			command += line + "\n"
		}
	}
	if len(helperLines) != 3 || helperLines[0] != "#!/bin/sh" || !strings.Contains(command, "--credential_helper=") {
		t.Fatal("the Bazel template changed shape", template)
	}
	private := t.TempDir()
	write := func(name string, body []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, body, mode) != nil {
			t.Fatal("write", name, err)
		}
		return path
	}
	// A writer publishes greet 1.0.0 with the template's curl.
	greeting := "Hello from the Bazel template\n"
	write("publish/greet-1.0.0.tar.gz", bazelModuleArchive(t, "greet-1.0.0", map[string]string{
		"MODULE.bazel": "module(name = \"greet\", version = \"1.0.0\")\n",
		"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
		"greeting.txt": greeting,
	}), 0o600)
	header := write("writer.header", []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0o600)
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", strings.NewReplacer("NAME-VERSION", "greet-1.0.0", "NAME/VERSION", "greet/1.0.0", "/private/path/writer.header", header).Replace(publish))
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "publish"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + private, "CURL_CA_BUNDLE=" + p.caFile}
	if err := cmd.Run(); err != nil {
		t.Fatal("publish with the template's curl", err, out.String())
	}
	// The reader's credential helper is the template's, with a token file.
	tokenFile := write("reader.token", []byte(reader), 0o600)
	helper := write("credential-helper", []byte(strings.ReplaceAll(strings.Join(helperLines, "\n")+"\n", "/private/path/reader.token", tokenFile)), 0o700)
	command = strings.ReplaceAll(command, "/private/path/credential-helper", helper)
	// The JVM trust store: the JDK's public roots, for the Bazel Central
	// Registry, and the operator's CA.
	truststore := write("truststore.p12", mustRead(t, filepath.Join(java, "lib/security/cacerts")), 0o600)
	if out, err := exec.Command(filepath.Join(java, "bin/keytool"), "-importcert", "-noprompt", "-alias", "cratectl-operator", "-file", p.caFile,
		"-keystore", truststore, "-storepass", "changeit").CombinedOutput(); err != nil {
		t.Fatal("keytool", err, string(out))
	}
	bin := filepath.Join(private, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil || os.Symlink(bazelisk, filepath.Join(bin, "bazel")) != nil {
		t.Fatal("bazel on PATH", err)
	}
	build := func(label string, trusted bool) (string, string, error) {
		t.Helper()
		home := filepath.Join(private, label)
		workspace := filepath.Join(home, "consumer")
		if err := os.MkdirAll(workspace, 0o700); err != nil {
			t.Fatal(err)
		}
		rc := "startup --batch\nstartup --output_user_root=" + filepath.Join(home, "bazel-out") + "\n" +
			"common --lockfile_mode=off\ncommon --repository_cache=" + filepath.Join(home, "repository-cache") + "\n"
		if trusted {
			rc += "startup --host_jvm_args=-Djavax.net.ssl.trustStore=" + truststore + "\nstartup --host_jvm_args=-Djavax.net.ssl.trustStorePassword=changeit\n"
		}
		for name, body := range map[string]string{
			".bazelrc":              rc,
			"consumer/MODULE.bazel": "module(name = \"consumer\")\nbazel_dep(name = \"greet\", version = \"1.0.0\")\n",
			"consumer/BUILD.bazel":  "genrule(name = \"out\", srcs = [\"@greet//:greeting.txt\"], outs = [\"out.txt\"], cmd = \"cp $< $@\")\n",
		} {
			if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", command)
		cmd.Dir, cmd.Stdout, cmd.Stderr = workspace, &out, &out
		// The launcher's own directory stays on PATH, as on a user's: the
		// bazelisk that npm installs (as on GitHub's runners) is a node
		// script, and node lives beside it.
		cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(bazelisk) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home,
			"BAZELISK_HOME=" + filepath.Join(root, ".cache/cratectl-bazelisk"), "USE_BAZEL_VERSION=9.3.3"}
		err := cmd.Run()
		_ = exec.Command("chmod", "-R", "u+w", filepath.Join(home, "bazel-out")).Run()
		return workspace, out.String(), err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/bazel/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, out2, err := build("untrusted", false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("Bazel sent a request to a server it could not verify", err, reached.Load(), out2)
	}
	workspace, out2, err := build("trusted", true)
	if err != nil {
		t.Fatal("bazel build through the template", err, out2)
	}
	if got, err := os.ReadFile(filepath.Join(workspace, "bazel-bin", "out.txt")); err != nil || string(got) != greeting {
		t.Fatal("the built output", err, string(got))
	}
}
