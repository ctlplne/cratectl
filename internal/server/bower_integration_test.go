//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/bower"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func bowerTarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("tarball")
	}
	return b.Bytes()
}

// Hosted Bower repositories with stock bower 1.8.14 and stock git: each
// published version becomes a deterministic commit and tag that bower reads
// through the registry endpoint and git's dumb HTTP protocol, with the
// credential in bower's registry URL and git's .netrc. Version ranges
// resolve to the right tags; a wrong credential, a package naming another
// name, a republished version, an ungranted reader of a restricted
// repository and a revoked credential are refused, and another tenant's
// repository of the same name holds nothing of this tenant's; search finds
// the package; retiring a version removes its tag until it is restored, and
// a denied version leaves the resolution until the denial is lifted; a
// group's owning member keeps a package whose versions it withholds rather
// than releasing it to a lower member's copy; replication carries the
// repository to another tenant.
// A release of a Bower package: two versions are published to a hosted
// build repository. A release naming the first version's tarball records it
// with the git objects of its commit, and no others. Before promotion stock
// bower cannot install the package from the stage; after it, bower installs
// that version there for a range that the unreleased second version would
// also satisfy. A release of the second version then makes it the one bower
// installs.
func TestReleasesPromoteBowerPackagesWithStockBower(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run bower; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	bowerCLI := filepath.Join(root, ".cache/cratectl-bower-1.8.14/node_modules/bower/bin/bower")
	if _, err := os.Stat(bowerCLI); err != nil {
		t.Fatal("stock bower 1.8.14 is required at", bowerCLI, err)
	}
	const builds, prod = "bower-builds", "bower-prod"
	f, done := newReleaseFixture(t, "bower-releases", store.BowerFormat, builds, prod)
	defer done()
	versions := map[string][]byte{}
	for _, v := range []string{"1.0.0", "1.1.0"} {
		versions[v] = bowerTarball(t, map[string]string{"greet-" + v + "/bower.json": `{"name":"greet","main":"greet.js"}`, "greet-" + v + "/greet.js": "module.exports = 'greet " + v + "'\n"})
		if w := mavenHTTP(t, f.p.s, f.builder, "PUT", "/bower/"+builds+"/greet/"+v+".tar.gz", string(versions[v])); w.Code != 201 {
			t.Fatal("publish to the build repository", v, w.Code, w.Body.String())
		}
	}
	host := strings.TrimPrefix(f.p.base, "http://")
	install := func(repo, constraint string) (string, error) {
		t.Helper()
		home := t.TempDir()
		app := filepath.Join(home, "app")
		os.MkdirAll(app, 0700)
		hostname, _, _ := strings.Cut(host, ":")
		os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine "+hostname+" login bower password "+f.reader+"\n"), 0600)
		registry := "http://bower:" + url.QueryEscape(f.reader) + "@" + host + "/bower/" + repo
		rc, _ := json.Marshal(map[string]any{"registry": map[string]any{"search": []string{registry}}, "interactive": false, "storage": map[string]string{"packages": filepath.Join(home, "cache")}})
		os.WriteFile(filepath.Join(app, ".bowerrc"), rc, 0600)
		os.WriteFile(filepath.Join(app, "bower.json"), []byte(`{"name":"app","dependencies":{"greet":"`+constraint+`"}}`), 0600)
		var out bytes.Buffer
		cmd := exec.Command(node, bowerCLI, "install", "--config.interactive=false")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
		if err := cmd.Run(); err != nil {
			return out.String(), err
		}
		got, _ := os.ReadFile(filepath.Join(app, "bower_components", "greet", "greet.js"))
		return string(got), nil
	}
	if out, err := install(prod, "^1.0.0"); err == nil {
		t.Fatal("bower installed from the stage before promotion", out)
	}
	created := f.release("greet", "1.0.0", "greet/1.0.0.tar.gz")
	objects, _, err := bower.Build(versions["1.0.0"], "greet", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	var recorded, want []string
	for _, a := range created.Manifest {
		recorded = append(recorded, a.Path)
	}
	want = append(want, "greet/1.0.0.tar.gz")
	for _, o := range objects {
		want = append(want, bower.ObjectPath("greet", o.ID))
	}
	slices.Sort(recorded)
	slices.Sort(want)
	if !slices.Equal(recorded, want) {
		t.Fatal("the release did not record exactly the version and its commit's objects", recorded, want)
	}
	f.promote("greet", "1.0.0")
	if got, err := install(prod, "^1.0.0"); err != nil || got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("bower install from the stage after promotion", err, got)
	}
	f.release("greet", "1.1.0", "greet/1.1.0.tar.gz")
	f.promote("greet", "1.1.0")
	if got, err := install(prod, "^1.0.0"); err != nil || got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("bower install of the second promoted version", err, got)
	}
	if got, err := install(prod, "~1.0.0"); err != nil || got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("bower install of the first promoted version", err, got)
	}
}

func TestBowerRepositoriesWithStockBower(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run bower; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	bowerCLI := filepath.Join(root, ".cache/cratectl-bower-1.8.14/node_modules/bower/bin/bower")
	if _, err := os.Stat(bowerCLI); err != nil {
		t.Fatal("stock bower 1.8.14 is required at", bowerCLI, err)
	}
	p, done := newReplicationPairWith(t, "bower-other", false)
	defer done()
	p.repositories("bower-a", store.BowerFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bower-private", Format: store.BowerFormat, Mode: "hosted", Access: "restricted"})
	version := func(v, body string) []byte {
		return bowerTarball(t, map[string]string{"greet-" + v + "/bower.json": `{"name":"greet","main":"greet.js"}`, "greet-" + v + "/greet.js": body})
	}
	v100, v110 := version("1.0.0", "module.exports = 'greet 1.0.0'\n"), version("1.1.0", "module.exports = 'greet 1.1.0'\n")
	put := func(want int, repo, path string, body []byte) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/bower/"+repo+"/"+path, string(body)); w.Code != want {
			t.Fatal("PUT", repo, path, w.Code, want, w.Body.String())
		}
	}
	put(400, "bower-a", "greet/1.0.0.tar.gz", bowerTarball(t, map[string]string{"bower.json": `{"name":"other"}`}))
	put(400, "bower-a", "greet/1.0.0.tar.gz", []byte("not a tarball"))
	// The same valid archive must be refused to a reader and accepted
	// from the owner. Check the coordinate before the owner's first PUT.
	reader := provisionReader(t, p, "bower-consumer")
	const first = "/bower/bower-a/greet/1.0.0.tar.gz"
	if w := mavenHTTP(t, p.s, reader, "PUT", first, string(v100)); w.Code != 403 {
		t.Fatal("reader publication", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", first, ""); w.Code != 404 {
		t.Fatal("a refused publication left a package", w.Code)
	}
	put(201, "bower-a", "greet/1.0.0.tar.gz", v100)
	put(201, "bower-a", "greet/1.1.0.tar.gz", v110)
	put(409, "bower-a", "greet/1.1.0.tar.gz", version("1.1.0", "module.exports = 'changed'\n"))
	put(201, "bower-private", "greet/1.0.0.tar.gz", v100)
	// A name with an underscore lists only its own versions: "g_eet" is not
	// a pattern that matches greet.
	put(201, "bower-a", "g_eet/9.9.9.tar.gz", bowerTarball(t, map[string]string{"bower.json": `{"name":"g_eet"}`, "x.js": "x\n"}))
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/bower/bower-a/g_eet.git/info/refs", ""); w.Code != 200 || strings.Contains(w.Body.String(), "v1.") || !strings.Contains(w.Body.String(), "refs/tags/v9.9.9") {
		t.Fatal("g_eet refs", w.Code, w.Body.String())
	}

	host := strings.TrimPrefix(p.base, "http://")
	install := func(want bool, token, repo, constraint string) string {
		t.Helper()
		home := t.TempDir()
		app := filepath.Join(home, "app")
		os.MkdirAll(app, 0700)
		hostname, _, _ := strings.Cut(host, ":")
		os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine "+hostname+" login bower password "+token+"\n"), 0600)
		registry := "http://bower:" + url.QueryEscape(token) + "@" + host + "/bower/" + repo
		rc, _ := json.Marshal(map[string]any{"registry": map[string]any{"search": []string{registry}}, "interactive": false, "storage": map[string]string{"packages": filepath.Join(home, "cache")}})
		os.WriteFile(filepath.Join(app, ".bowerrc"), rc, 0600)
		os.WriteFile(filepath.Join(app, "bower.json"), []byte(`{"name":"app","dependencies":{"greet":"`+constraint+`"}}`), 0600)
		var out bytes.Buffer
		cmd := exec.Command(node, bowerCLI, "install", "--config.interactive=false")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("bower install", repo, constraint, err, out.String())
		}
		got, _ := os.ReadFile(filepath.Join(app, "bower_components", "greet", "greet.js"))
		return string(got)
	}
	if got := install(true, reader, "bower-a", "~1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("~1.0.0 resolved", got)
	}
	if got := install(true, reader, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("^1.0.0 resolved", got)
	}
	install(false, "not-a-valid-token-for-this-registry-0000", "bower-a", "^1.0.0")
	// A revoked credential stops bower at once.
	revoked := provisionReader(t, p, "bower-revoked")
	if got := install(true, revoked, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("install before revocation", got)
	}
	if err := store.Revoke(context.Background(), p.ownerDSN, revoked); err != nil {
		t.Fatal(err)
	}
	install(false, revoked, "bower-a", "^1.0.0")
	// Another tenant's repository of the same name holds nothing of this
	// tenant's: its reader cannot install the package from it.
	install(false, p.replicaReader, "bower-a", "^1.0.0")
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/bower/bower-a/packages/greet", ""); w.Code != 404 {
		t.Fatal("another tenant looked up this tenant's package", w.Code, w.Body.String())
	}
	outsider := provisionReader(t, p, "bower-outsider")
	if w := mavenHTTP(t, p.s, outsider, "GET", "/bower/bower-private/packages/greet", ""); w.Code != 403 && w.Code != 404 {
		t.Fatal("an ungranted reader looked up a restricted Bower package", w.Code)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=greet", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "greet/1.1.0.tar.gz") {
		t.Fatal("search", w.Code, w.Body.String())
	}
	// Lifecycle: retiring 1.1.0 removes its tag until it is restored.
	state, err := p.s.DB.ArtifactState(context.Background(), p.source, "bower-a", "greet/1.1.0.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: "greet/1.1.0.tar.gz", Digest: crypt.Digest(v110), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture version"}
	if w := api("PUT", "/api/v1/repositories/bower-a/artifacts/lifecycle", input, "bower-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if got := install(true, reader, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("a retired version was still resolved", got)
	}
	if state, err = p.s.DB.ArtifactState(context.Background(), p.source, "bower-a", "greet/1.1.0.tar.gz"); err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture version"
	if w := api("PUT", "/api/v1/repositories/bower-a/artifacts/lifecycle", input, "bower-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if got := install(true, reader, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("the restored version was not resolved", got)
	}
	// Policy: a denied version leaves the resolution until the denial is
	// lifted.
	pairDecide(t, p, "bower-a", "greet/1.1.0.tar.gz", "denied")
	if got := install(true, reader, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("a denied version was still resolved", got)
	}
	install(false, reader, "bower-a", "~1.1.0")
	pairDecide(t, p, "bower-a", "greet/1.1.0.tar.gz", "allowed")
	if got := install(true, reader, "bower-a", "~1.1.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("the allowed version was not resolved", got)
	}
	// Retention keeps each package's newest version (ADR 0155): older
	// versions are retired and leave the tags, until restored.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bower-retained", Format: store.BowerFormat, Mode: "hosted", Access: "tenant"})
	v200 := version("2.0.0", "module.exports = 'greet 2.0.0'\n")
	for _, v := range []struct {
		path string
		body []byte
	}{{"greet/1.0.0.tar.gz", v100}, {"greet/1.1.0.tar.gz", v110}, {"greet/2.0.0.tar.gz", v200}} {
		put(201, "bower-retained", v.path, v.body)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, "bower-retained", 1)
	if progress["retired"] != int64(2) || items["greet/2.0.0.tar.gz"].Status != "newest" {
		t.Fatal("package retention", progress, items)
	}
	if got := install(true, reader, "bower-retained", "*"); got != "module.exports = 'greet 2.0.0'\n" {
		t.Fatal("the newest version after retention", got)
	}
	install(false, reader, "bower-retained", "~1.1.0")
	restoreRetired(t, p.s, p.sourceOwner, "bower-retained", items["greet/1.1.0.tar.gz"])
	if got := install(true, reader, "bower-retained", "~1.1.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("a restored version", got)
	}
	// A group resolves each package from the first member holding it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bower-empty", Format: store.BowerFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "bower-all", Format: store.BowerFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"bower-empty", "bower-a"}}})
	if got := install(true, reader, "bower-all", "~1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("bower install through the group", got)
	}
	put(405, "bower-all", "greet/2.0.0.tar.gz", version("2.0.0", "x"))
	// The first member holding a package owns it through a group even while
	// all its versions are denied: the group then resolves none of them,
	// never a lower member's copy, until the denial is lifted (ADR 0094).
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bower-b", Format: store.BowerFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "bower-owned", Format: store.BowerFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"bower-a", "bower-b"}}})
	put(201, "bower-b", "greet/1.0.0.tar.gz", version("1.0.0", "module.exports = 'greet from b'\n"))
	if got := install(true, reader, "bower-owned", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("the group did not resolve its owning member's version", got)
	}
	owned := []string{"greet/1.0.0.tar.gz", "greet/1.1.0.tar.gz"}
	for _, path := range owned {
		pairDecide(t, p, "bower-a", path, "denied")
	}
	if got := install(false, reader, "bower-owned", "^1.0.0"); got != "" {
		t.Fatal("the group fell through to a lower member's copy", got)
	}
	for _, path := range owned {
		pairDecide(t, p, "bower-a", path, "allowed")
	}
	if got := install(true, reader, "bower-owned", "~1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("the group after the denial was lifted", got)
	}
	// A proxy in another tenant serves the hosted repository; each object is
	// admitted only when its content matches its name.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "bower-proxy", Format: store.BowerFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + "/bower/bower-a/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-bower"},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	if got := install(true, p.replicaReader, "bower-proxy", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("bower install through the proxy", got)
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/bower/bower-proxy/greet/2.0.0.tar.gz", string(version("2.0.0", "x"))); w.Code < 400 {
		t.Fatal("a proxy accepted a publication", w.Code)
	}
	// A proxy that keeps nothing fresh installs from revalidated metadata,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "bower-proxy", func(name string) {
		if got := install(true, p.replicaReader, name, "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
			t.Fatal("bower install through a never-fresh proxy", name, got)
		}
	})
	// Replication carries the packages and their git objects.
	if got := p.replicate("bower-a"); got["copied"] < 4 {
		t.Fatal("replication", got)
	}
	if got := install(true, p.replicaReader, "bower-a", "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("bower install from the replica", got)
	}
}

// The Bower template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS with the operator's
// CA, the template's curl publishes a version with a writer's header file,
// and stock bower installs it through the .bowerrc registry the template
// gives, with a reader's token, while git reads the same token from the
// netrc entry the template names.
func TestClientConfigurationBowerTemplateWorksWithStockBower(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run bower; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	bowerCLI := filepath.Join(root, ".cache/cratectl-bower-1.8.14/node_modules/bower/bin/bower")
	if _, err := os.Stat(bowerCLI); err != nil {
		t.Fatal("stock bower 1.8.14 is required at", bowerCLI, err)
	}
	p, done := newReplicationPairWith(t, "bower-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "bower-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.BowerFormat, Mode: "hosted", Access: "tenant"})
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
	lines := strings.Split(template, "\n")
	if len(lines) < 4 || !strings.HasPrefix(lines[1], `{"registry"`) || !strings.HasPrefix(lines[3], "curl ") {
		t.Fatal("the Bower template changed shape", template)
	}
	_, netrcEntry, ok := strings.Cut(lines[0], "(machine ")
	if !ok {
		t.Fatal("the Bower template names no netrc entry", lines[0])
	}
	netrcEntry = "machine " + strings.TrimSuffix(netrcEntry, ")")
	private := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", name, err)
		}
		return path
	}
	// A writer publishes greet 1.0.0 with the template's curl.
	write("publish/greet-1.0.0.tar.gz", string(bowerTarball(t, map[string]string{"greet-1.0.0/bower.json": `{"name":"greet","main":"greet.js"}`, "greet-1.0.0/greet.js": "module.exports = 'template greet'\n"})))
	header := write("writer.header", "Authorization: Bearer "+p.sourceOwner+"\n")
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", strings.ReplaceAll(lines[3], "/private/path/writer.header", header))
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "publish"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + private, "CURL_CA_BUNDLE=" + p.caFile}
	if err := cmd.Run(); err != nil {
		t.Fatal("publish with the template's curl", err, out.String())
	}
	// A reader installs through the template's .bowerrc and netrc entry.
	home := filepath.Join(private, "home")
	write("home/.netrc", strings.ReplaceAll(netrcEntry, "READER_TOKEN", reader)+"\n")
	write("app/.bowerrc", strings.ReplaceAll(lines[1], "READER_TOKEN", url.QueryEscape(reader)))
	write("app/bower.json", `{"name":"app","dependencies":{"greet":"^1.0.0"}}`)
	out.Reset()
	cmd = exec.Command(node, bowerCLI, "install", "--config.interactive=false")
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "app"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"NODE_EXTRA_CA_CERTS=" + p.caFile, "GIT_SSL_CAINFO=" + p.caFile}
	if err := cmd.Run(); err != nil {
		t.Fatal("bower install through the template", err, out.String())
	}
	if got, err := os.ReadFile(filepath.Join(private, "app/bower_components/greet/greet.js")); err != nil || string(got) != "module.exports = 'template greet'\n" {
		t.Fatal("the installed component", err, string(got))
	}
}
