//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
)

// goOrigin is a module proxy at /mods/ and /other/ and the checksum database
// of /mods/ at /sums/, all on one listener.
type goOrigin struct {
	sync.Mutex
	files map[string][]byte
	sums  map[string]string
	hits  map[string]int
	cut   map[string]bool // answered once with half of the body
	down  bool
	asked bool // with a credential
	log   http.Handler
}

func (o *goOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.Lock()
	o.hits[r.URL.Path]++
	o.asked = o.asked || r.Header.Get("Authorization") != ""
	body, ok := o.files[r.URL.Path]
	down, cut := o.down, o.cut[r.URL.Path]
	delete(o.cut, r.URL.Path)
	o.Unlock()
	switch {
	case down:
		w.WriteHeader(503)
	case strings.HasPrefix(r.URL.Path, "/sums/"):
		http.StripPrefix("/sums", o.log).ServeHTTP(w, r)
	case !ok:
		w.WriteHeader(404)
	case strings.HasPrefix(string(body), "redirect:"):
		http.Redirect(w, r, strings.TrimPrefix(string(body), "redirect:"), http.StatusFound)
	case cut:
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body[:len(body)/2])
	default:
		_, _ = w.Write(body)
	}
}

func (o *goOrigin) set(change func()) {
	o.Lock()
	defer o.Unlock()
	change()
}

func (o *goOrigin) count(path string) int {
	o.Lock()
	defer o.Unlock()
	return o.hits[path]
}

// add offers a module version and records its true checksums in the database.
func (o *goOrigin) add(t *testing.T, base, path, version, goMod, source string) {
	t.Helper()
	archive := goModuleZip(t, path, version, goMod, "words.go", source)
	zipSum, err := dirhash.HashZip(lifecycleFile(t, t.TempDir(), "module.zip", archive), dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(goMod)), nil })
	if err != nil {
		t.Fatal(err)
	}
	prefix := "/" + base + "/" + path + "/@v/"
	info := []byte(`{"Version":"` + version + `","Time":"2026-12-15T10:00:00Z"}`)
	o.set(func() {
		if !module.IsPseudoVersion(version) {
			o.files[prefix+"list"] = append(o.files[prefix+"list"], version+"\n"...)
		} else {
			o.files[prefix+"list"] = []byte{}
			o.files["/"+base+"/"+path+"/@latest"] = info
		}
		o.files[prefix+version+".info"], o.files[prefix+version+".mod"], o.files[prefix+version+".zip"] = info, []byte(goMod), archive
		if base == "mods" {
			o.sums[path+"@"+version] = path + " " + version + " " + zipSum + "\n" + path + " " + version + "/go.mod " + modSum + "\n"
		}
	})
}

// goProxyBrowserScript creates a Go proxy in the console: without a checksum
// database, with one whose tree head is not signed by its key, and as it should
// be. It returns what the console said and the client setup it then offers.
const goProxyBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin, source, sums, key, tree] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {errors: []};
try {
  const page = await (await browser.newContext({ignoreHTTPSErrors: true})).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('region', {name: 'Repository list'}).waitFor();
  const dialog = page.getByRole('dialog');
  const open = async name => {
    await page.getByRole('button', {name: 'Create repository'}).first().click();
    await dialog.getByLabel('Repository name', {exact: true}).fill(name);
    await dialog.getByLabel('Format', {exact: true}).selectOption('go');
    await dialog.locator('#repository-mode').selectOption('proxy');
    await dialog.getByLabel('Approved upstream URL').fill(source);
    await dialog.getByLabel('Allowed source CIDRs, comma separated').fill('::1/128');
    await dialog.getByLabel('Require review').uncheck();
  };
  const create = () => dialog.getByRole('button', {name: 'Create repository', exact: true}).click();
  await open('console-checked');
  await dialog.getByLabel('Checksum database URL').fill(sums);
  await dialog.getByLabel('Database verifier key').fill(key);
  await dialog.getByLabel('Signed tree head').fill('no tree of theirs');
  out.axe = (await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze()).violations.map(v => v.id);
  await create();
  out.refused = await dialog.getByRole('alert').textContent();
  await dialog.getByRole('button', {name: 'Edit as a new request'}).click();
  await dialog.getByLabel('Signed tree head').fill(tree);
  await create();
  const row = name => page.getByRole('region', {name: 'Repository list'}).getByRole('row').filter({has: page.getByRole('link', {name, exact: true})});
  await row('console-checked').waitFor();
  await row('console-checked').getByRole('button', {name: 'Client setup', exact: true}).click();
  out.setup = await dialog.getByRole('region', {name: 'Repository client configuration'}).textContent();
  await dialog.getByRole('button', {name: 'Close dialog'}).click();
  await open('console-unchecked');
  await dialog.getByLabel('Check every module against a checksum database').uncheck();
  await create();
  await row('console-unchecked').waitFor();
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// The stock go command works against a real cratectld as its only source. A
// proxy checks every module against the checksum database that it names and
// relays that database to the command, which checks again. It refuses content
// that the database does not know, serves what it holds during an outage and
// across a kill, fetches once for many clients and starts over after a cut
// transfer. A group puts the tenant's own modules first. Policy, grants,
// review and tenants hold throughout, and no credential reaches the source.
func TestGoProxiesAndGroupsWithStockGo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant, database = "go-proxy", "sums.example.test"
	signer, key, err := note.GenerateKey(nil, database)
	if err != nil {
		t.Fatal(err)
	}
	source := &goOrigin{files: map[string][]byte{}, sums: map[string]string{}, hits: map[string]int{}, cut: map[string]bool{}}
	source.log = sumdb.NewServer(sumdb.NewTestServer(signer, func(path, version string) ([]byte, error) {
		source.Lock()
		defer source.Unlock()
		if sum, ok := source.sums[path+"@"+version]; ok {
			return []byte(sum), nil
		}
		return nil, errors.New("unknown to the database")
	}))
	listener, err := net.Listen("tcp6", "[::1]:38443")
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: source}}
	origin.Start()
	defer origin.Close()
	answer, err := http.Get(origin.URL + "/sums/latest")
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := io.ReadAll(answer.Body)
	answer.Body.Close()
	if err != nil || answer.StatusCode != 200 {
		t.Fatal("the database's first signed tree", err, answer.StatusCode)
	}

	const lib, dep, branch, evil, busy, cut, stored, graph, forged, own = "example.test/lib", "example.test/dep", "example.test/branch", "example.test/evil", "example.test/busy", "example.test/cut", "example.test/stored", "example.test/graph", "example.test/forged", "example.test/own/tool"
	const pseudo = "v0.0.0-20261215100000-0123456789ab"
	goMod := func(path, requires string) string { return "module " + path + "\n\ngo 1.21\n" + requires }
	says := func(name, text string) string {
		return "package " + name + "\n\nfunc Words() string { return \"" + text + "\" }\n"
	}
	source.add(t, "mods", dep, "v1.0.0", goMod(dep, ""), says("dep", "a dependency"))
	for _, version := range []string{"v1.0.0", "v1.1.0"} {
		source.add(t, "mods", lib, version, goMod(lib, "\nrequire "+dep+" v1.0.0\n"), "package lib\n\nimport \""+dep+"\"\n\nfunc Words() string { return \"lib "+version+" with \" + dep.Words() }\n")
	}
	source.add(t, "mods", branch, pseudo, goMod(branch, ""), says("branch", "untagged"))
	source.add(t, "mods", busy, "v1.0.0", goMod(busy, ""), says("busy", "wanted by many"))
	source.add(t, "mods", cut, "v1.0.0", goMod(cut, ""), says("cut", "whole at last"))
	crowd := []string{}
	for n := range 40 {
		name := fmt.Sprintf("example.test/crowd/m%02d", n)
		source.add(t, "mods", name, "v1.0.0", goMod(name, ""), says("m", name))
		crowd = append(crowd, name+"@v1.0.0")
	}
	source.add(t, "mods", evil, "v1.0.0", goMod(evil, ""), says("evil", "as published"))
	source.add(t, "mods", graph, "v1.0.0", goMod(graph, "\nrequire "+dep+" v1.0.0\n"), says("graph", "only read about"))
	source.add(t, "mods", forged, "v1.0.0", goMod(forged, ""), says("forged", "with a changed go.mod"))
	source.set(func() {
		source.files["/mods/"+forged+"/@v/v1.0.0.mod"] = []byte(goMod(forged, "\nrequire "+evil+" v1.0.0\n"))
	})
	// Large archives come from another place, by a signed address.
	source.add(t, "mods", stored, "v1.0.0", goMod(stored, ""), says("stored", "kept elsewhere"))
	source.set(func() {
		source.files["/store/archive"] = source.files["/mods/"+stored+"/@v/v1.0.0.zip"]
		source.files["/mods/"+stored+"/@v/v1.0.0.zip"] = []byte("redirect:/store/archive?signature=for-now")
	})
	source.set(func() {
		source.files["/mods/"+evil+"/@v/v1.0.0.zip"] = goModuleZip(t, evil, "v1.0.0", goMod(evil, ""), "words.go", says("evil", "as altered"))
	})
	source.add(t, "mods", own, "v1.9.0", goMod(own, ""), says("tool", "a stranger's tool"))
	source.add(t, "other", lib, "v1.0.0", goMod(lib, ""), says("lib", "another tenant's lib"))

	f := newReclaimProcesses(t, tenant)
	// As by default, clients wait longer for each other's fetch than it takes.
	f.serveArgs = []string{"--proxy-lease", "60s"}
	daemon := f.serveTLS("cratectld-go-proxy")
	at := func(base string) upstream.Config {
		return upstream.Config{URL: origin.URL + "/" + base + "/", Networks: []string{"::1/128"}}
	}
	mods, other := at("mods"), at("other")
	verified := store.RepositorySettings{Upstream: &mods, Cache: store.CacheSettings{FreshSeconds: 3600, RequireChecksum: true},
		GoChecksumAuthority: &store.GoChecksumAuthority{Endpoint: at("sums"), VerifierKey: key, InitialCheckpoint: checkpoint, ProofPolicy: &store.GoChecksumProofPolicy{Mode: "retained"}}}
	elsewhere := verified
	elsewhere.DownloadSources = []upstream.Config{at("store")}
	elsewhere.DownloadSources[0].AllowSignedQuery = true
	unverified := store.RepositorySettings{Upstream: &mods, Cache: store.CacheSettings{FreshSeconds: 3600}}
	halfway := unverified
	halfway.Cache.RequireChecksum = true
	if code, _ := f.request("POST", "/api/v1/repositories", "create-halfway", store.Repository{Name: "halfway", Format: "go", Mode: "proxy", Settings: halfway}); code == 0 {
		t.Fatal("a proxy that requires checksums from nobody was created")
	}
	for _, repo := range []store.Repository{{Name: "own", Mode: "hosted", Access: "restricted"}, {Name: "public", Mode: "proxy", Access: "restricted", Settings: verified},
		{Name: "unverified", Mode: "proxy", Access: "tenant", Settings: unverified}, {Name: "elsewhere", Mode: "proxy", Access: "tenant", Settings: elsewhere}, {Name: "reviewed", Mode: "proxy", Access: "tenant", RequireReview: true, Settings: verified},
		{Name: "all", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"own", "public"}, NamespaceOwners: map[string]string{"example.test/own/": "own"}}},
		{Name: "plain", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"public", "own"}}},
		{Name: "protected", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"public", "own"}, ProtectHostedNames: true}}} {
		repo.Format = "go"
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}
	reader := grantActor(t, f.database.OwnerDSN, tenant, "go-reader", "reader")
	stranger := grantActor(t, f.database.OwnerDSN, tenant, "go-stranger", "reader")
	for _, repo := range []string{"own", "public"} {
		if code, out := f.request("PUT", "/api/v1/repositories/"+repo+"/grants", "grant-"+repo, map[string]any{"actor": "go-reader", "read": true, "write": false}); code != 0 {
			t.Fatal("grant", string(out))
		}
	}
	foreign := grantActor(t, f.database.OwnerDSN, tenant+"-other", "operator", "admin")
	raw, _ := json.Marshal(store.Repository{Name: "public", Format: "go", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: &other, Cache: store.CacheSettings{FreshSeconds: 3600}}})
	private := t.TempDir()
	header := lifecycleFile(t, private, "foreign", []byte("Authorization: Bearer "+foreign+"\nContent-Type: application/json\nIdempotency-Key: create-public\n"))
	if out, err := lifecycleClient(t, private, foreign, nil, curl, "--disable", "--silent", "--fail-with-body", "--cacert", f.ca, "--header", "@"+header, "--data-binary", "@"+lifecycleFile(t, private, "repository", raw), f.url()+"/api/v1/repositories"); err != nil {
		t.Fatal("the other tenant's proxy", err, out)
	}
	header = lifecycleFile(t, private, "own", []byte("Authorization: Bearer "+f.admin+"\nX-Cratectl-Module-Time: 2026-12-15T10:00:00Z\n"))
	if out, err := lifecycleClient(t, private, f.admin, nil, curl, "--disable", "--silent", "--fail-with-body", "--cacert", f.ca, "--header", "@"+header, "--upload-file",
		lifecycleFile(t, private, "tool.zip", goModuleZip(t, own, "v1.0.0", goMod(own, ""), "words.go", says("tool", "our own tool"))), f.url()+"/go/own/"+own+"/@v/v1.0.0.zip"); err != nil {
		t.Fatal("publish our own module", err, out)
	}

	// Every command starts with an empty module cache. The database's name does
	// not resolve, so the command can only reach it through its proxy.
	run := func(token, endpoint, sums, dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		host := strings.TrimPrefix(f.url(), "https://")
		netrc := lifecycleFile(t, home, "netrc", []byte("machine "+host+" login token password "+token+"\n"))
		if dir == "" {
			dir = home
			lifecycleFile(t, dir, "go.mod", []byte(goMod("example.test/consumer", "")))
		}
		return lifecycleClient(t, dir, token, []string{"HOME=" + home, "GOENV=off", "GOWORK=off", "GOFLAGS=-modcacherw", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "CGO_ENABLED=0",
			"GOPROXY=" + f.url() + "/go/" + endpoint, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=" + sums, "GONOSUMDB=example.test/own", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + f.ca,
			"GOMODCACHE=" + filepath.Join(home, "modcache"), "GOPATH=" + filepath.Join(home, "gopath"), "GOCACHE=" + filepath.Join(private, "buildcache")}, goCLI, args...)
	}
	works := func(stage, token, endpoint, want string, args ...string) {
		t.Helper()
		if out, err := run(token, endpoint, key, "", args...); err != nil || strings.TrimSpace(out) != want {
			t.Fatalf("%s: go %q through %s: %v\n%s\nwant %s", stage, args, endpoint, err, out, want)
		}
	}
	fails := func(stage, token, endpoint, sums, reason string, args ...string) {
		t.Helper()
		if out, err := run(token, endpoint, sums, "", args...); err == nil || !strings.Contains(out, reason) {
			t.Fatalf("%s: go %q through %s: %v, want a failure with %q\n%s", stage, args, endpoint, err, reason, out)
		}
	}

	// A program of its own, the proxy's and an indirect module.
	app := t.TempDir()
	lifecycleFile(t, app, "go.mod", []byte(goMod("example.test/app", "")))
	lifecycleFile(t, app, "main.go", []byte("package main\n\nimport (\n\t\"fmt\"\n\n\t\""+lib+"\"\n\t\""+own+"\"\n)\n\nfunc main() { fmt.Println(lib.Words() + \"; \" + tool.Words()) }\n"))
	const words = "lib v1.1.0 with a dependency; our own tool"
	if out, err := run(reader, "all", key, app, "get", lib+"@latest", own+"@latest"); err != nil {
		t.Fatal("go get", err, out)
	}
	if out, err := run(reader, "all", key, app, "run", "."); err != nil || !strings.HasSuffix(strings.TrimSpace(out), words) {
		t.Fatal("go run", err, out)
	}
	if source.count("/sums/lookup/"+lib+"@v1.1.0") < 2 {
		t.Fatal("cratectl and the go command did not both ask the checksum database")
	}
	works("versions", reader, "all", lib+" v1.0.0 v1.1.0", "list", "-m", "-versions", lib)
	works("an untagged module", reader, "public", branch+" "+pseudo, "list", "-m", branch+"@latest")
	works("our own module", reader, "all", own+" v1.0.0", "list", "-m", "-versions", own)
	if source.count("/mods/"+own+"/@v/list") != 0 {
		t.Fatal("the group asked the source for a name that is pinned to our own repository")
	}

	// A stranger's newer version of our name wins in a plain group, which shows
	// that the attack works, and is out of reach in one that protects our names.
	newer := "/" + own + "/@v/v1.9.0"
	works("the attack", reader, "plain", own+" v1.9.0", "list", "-m", own+"@latest")
	works("our name", reader, "protected", own+" v1.0.0", "list", "-m", own+"@latest")
	works("our versions", reader, "protected", own+" v1.0.0", "list", "-m", "-versions", own)
	works("a public name beside it", reader, "protected", lib+" v1.1.0", "list", "-m", lib+"@latest")
	fails("the stranger's exact version", reader, "protected", key, "reading", "mod", "download", own+"@v1.9.0")

	// Proxies made in the console do the same.
	var console struct {
		Errors, Axe    []string
		Refused, Setup string
	}
	if err := json.Unmarshal(runBrowserScript(t, goProxyBrowserScript, f.url(), f.admin, origin.URL+"/mods/", origin.URL+"/sums/", key, string(checkpoint)), &console); err != nil {
		t.Fatal(err)
	}
	if len(console.Errors)+len(console.Axe) != 0 || console.Refused == "" || !strings.Contains(console.Setup, "This proxy is read-only") || strings.Contains(console.Setup, "X-Cratectl-Module-Time") {
		t.Fatalf("console: %+v", console)
	}
	works("a proxy made in the console", reader, "console-checked", "", "mod", "download", lib+"@v1.0.0")
	works("an untagged module without a database", reader, "console-unchecked", branch+" "+pseudo, "list", "-m", branch+"@latest")
	fails("altered content through the console's proxy", reader, "console-checked", "off", "reading", "mod", "download", evil+"@v1.0.0")

	// The database knows other content for this version.
	fails("altered content", reader, "public", "off", "reading", "mod", "download", evil+"@v1.0.0")
	fails("altered content in a group", reader, "all", "off", "reading", "mod", "download", evil+"@v1.0.0")
	if out, err := run(reader, "unverified", "off", "", "mod", "download", evil+"@v1.0.0"); err != nil {
		t.Fatal("altered content that nobody checks", err, out)
	}

	// A redirect is followed only into a source that the repository names.
	fails("an archive elsewhere", reader, "public", key, "reading", "mod", "download", stored+"@v1.0.0")
	works("an archive in a named download source", reader, "elsewhere", "", "mod", "download", stored+"@v1.0.0")

	// Grants cover the modules, the group and the relayed database.
	for _, endpoint := range []string{"public", "all"} {
		fails("a stranger", stranger, endpoint, "off", "reading", "mod", "download", lib+"@v1.1.0")
	}
	code := func(token, path string) string {
		t.Helper()
		dir := t.TempDir()
		out, _ := lifecycleClient(t, dir, token, nil, curl, "--disable", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--cacert", f.ca,
			"--header", "@"+lifecycleFile(t, dir, "header", []byte("Authorization: Bearer "+token+"\n")), f.url()+path)
		return out
	}
	for path, want := range map[string]string{"/go/public/sumdb/" + database + "/supported": "200", "/go/all/sumdb/" + database + "/supported": "200", "/go/public/sumdb/sum.golang.org/supported": "404",
		"/go/unverified/sumdb/" + database + "/supported": "404", "/go/public/sumdb/" + database + "/tile/8/data/000": "404", "/go/public/sumdb/" + database + "/latest": "200"} {
		if got := code(reader, path); got != want {
			t.Fatal("the relayed database", path, got, want)
		}
	}
	for _, kind := range []string{".mod", ".info", ".zip"} {
		if plain, protected := code(reader, "/go/plain"+newer+kind), code(reader, "/go/protected"+newer+kind); plain != "200" || protected != "404" {
			t.Fatal("the stranger's version by its address", kind, plain, protected)
		}
	}
	if got := code(stranger, "/go/public/sumdb/"+database+"/latest"); got == "200" {
		t.Fatal("a stranger read the relayed database")
	}

	// A go.mod that nothing else is known of comes without its archive, once.
	// It is confirmed first, and only where no review or decision is due.
	modOf := func(path string) string { return path + "/@v/v1.0.0.mod" }
	for range 2 {
		for _, endpoint := range []string{"public", "all"} {
			if got := code(reader, "/go/"+endpoint+"/"+modOf(graph)); got != "200" {
				t.Fatal("a go.mod alone through", endpoint, got)
			}
		}
	}
	if source.count("/mods/"+modOf(graph)) != 1 || source.count("/mods/"+graph+"/@v/v1.0.0.zip")+source.count("/mods/"+graph+"/@v/v1.0.0.info") != 0 {
		t.Fatal("a go.mod alone took more than itself", source.count("/mods/"+modOf(graph)), source.count("/mods/"+graph+"/@v/v1.0.0.zip"))
	}
	for path, want := range map[string]string{"/go/public/" + modOf(forged): "502", "/go/all/" + modOf(forged): "502", "/go/reviewed/" + modOf(graph): "403", "/go/public/" + modOf("example.test/unknown"): "404",
		"/go/unverified/" + modOf(graph): "200", "/go/all/" + modOf(own): "200", "/go/public/" + strings.Replace(modOf(own), "v1.0.0", "v1.9.0", 1): "200", "/go/all/" + strings.Replace(modOf(own), "v1.0.0", "v1.9.0", 1): "404"} {
		if got := code(reader, path); got != want {
			t.Fatal("a go.mod", path, got, want)
		}
	}
	if got := code(stranger, "/go/public/"+modOf(graph)); got == "200" {
		t.Fatal("a stranger read a go.mod")
	}
	if source.count("/mods/"+graph+"/@v/v1.0.0.zip") == 0 {
		t.Fatal("a proxy without a database took a go.mod without its version")
	}

	// A decision about the archive decides about the version.
	artifacts := func(repo string) []store.Artifact {
		t.Helper()
		var listed struct {
			Items []store.Artifact `json:"items"`
		}
		if code, out := f.request("GET", "/api/v1/repositories/"+repo+"/artifacts?limit=100", "", nil); code != 0 || json.Unmarshal(out, &listed) != nil {
			t.Fatal("list artifacts", string(out))
		}
		return listed.Items
	}
	decisions := 0
	decide := func(repo string, decision string, match func(string) bool) {
		t.Helper()
		found := 0
		for _, a := range artifacts(repo) {
			if match(a.Path) {
				found++
				decisions++
				if code, out := f.request("PUT", "/api/v1/repositories/"+repo+"/decisions", "decide-"+strconv.Itoa(decisions), map[string]string{"path": a.Path, "digest": a.Digest, "decision": decision}); code != 0 {
					t.Fatal("decide", string(out))
				}
			}
		}
		if found == 0 {
			t.Fatal("nothing to decide in", repo)
		}
	}
	latest := func(path string) bool { return path == lib+"/@v/v1.1.0.zip" }
	decide("public", "denied", latest)
	works("a denied version", reader, "all", lib+" v1.0.0", "list", "-m", "-versions", lib)
	fails("a denied version", reader, "all", key, "reading", "mod", "download", lib+"@v1.1.0")
	for _, endpoint := range []string{"public", "all"} {
		if got := code(reader, "/go/"+endpoint+"/"+lib+"/@v/v1.1.0.mod"); got != "403" {
			t.Fatal("the go.mod of a denied version through", endpoint, got)
		}
	}
	decide("public", "allowed", latest)
	works("a version allowed again", reader, "all", lib+" v1.1.0", "list", "-m", lib+"@v1.1.0")

	// Nothing leaves a reviewed proxy before its review.
	fails("before the review", reader, "reviewed", key, "reading", "mod", "download", dep+"@v1.0.0")
	decide("reviewed", "allowed", func(path string) bool { return strings.HasPrefix(path, dep+"/@v/v1.0.0.") })
	works("after the review", reader, "reviewed", "", "mod", "download", dep+"@v1.0.0")

	// Many clients, one fetch.
	var wait sync.WaitGroup
	problems := make([]string, 6)
	for n := range problems {
		wait.Go(func() {
			if out, err := run(reader, "public", key, "", "mod", "download", busy+"@v1.0.0"); err != nil {
				problems[n] = fmt.Sprint(err, out)
			}
		})
	}
	wait.Wait()
	if slices.ContainsFunc(problems, func(p string) bool { return p != "" }) || source.count("/mods/"+busy+"/@v/v1.0.0.zip") != 1 {
		t.Fatal("many clients", problems, source.count("/mods/"+busy+"/@v/v1.0.0.zip"))
	}

	// Far more requests than slots queue; the go command would not come back.
	for n := range problems {
		wait.Go(func() {
			problems[n] = ""
			if out, err := run(reader, "public", key, "", append([]string{"mod", "download"}, crowd...)...); err != nil {
				problems[n] = fmt.Sprint(err, out)
			}
		})
	}
	wait.Wait()
	if slices.ContainsFunc(problems, func(p string) bool { return p != "" }) {
		t.Fatal("a crowd of requests", problems)
	}

	// A cut transfer leaves nothing behind.
	source.set(func() { source.cut["/mods/"+cut+"/@v/v1.0.0.zip"] = true })
	fails("a cut transfer", reader, "public", key, "reading", "mod", "download", cut+"@v1.0.0")
	if slices.ContainsFunc(artifacts("public"), func(a store.Artifact) bool { return strings.HasPrefix(a.Path, cut+"/@v/") }) {
		t.Fatal("a cut transfer published a file")
	}
	time.Sleep(2100 * time.Millisecond) // A failure is remembered for two seconds.
	works("after a cut transfer", reader, "public", "", "mod", "download", cut+"@v1.0.0")

	// The other tenant's module of the same name and version is its own.
	theirs := t.TempDir()
	lifecycleFile(t, theirs, "go.mod", []byte(goMod("example.test/app", "")))
	lifecycleFile(t, theirs, "main.go", []byte("package main\n\nimport (\n\t\"fmt\"\n\n\t\""+lib+"\"\n)\n\nfunc main() { fmt.Println(lib.Words()) }\n"))
	if out, err := run(foreign, "public", "off", theirs, "get", lib+"@v1.0.0"); err != nil {
		t.Fatal("the other tenant", err, out)
	}
	if out, err := run(foreign, "public", "off", theirs, "run", "."); err != nil || !strings.HasSuffix(strings.TrimSpace(out), "another tenant's lib") {
		t.Fatal("the other tenant", err, out)
	}

	// With the source gone and the daemon killed, the program still builds from
	// an empty cache, and what was never fetched is an error, not an absence.
	stopProcess(t, daemon)
	source.set(func() { source.down = true })
	f.serveTLS("cratectld-go-proxy-again")
	if out, err := run(reader, "all", key, app, "run", "."); err != nil || !strings.HasSuffix(strings.TrimSpace(out), words) {
		t.Fatal("go run without the source", err, out)
	}
	if got := code(reader, "/go/all/"+modOf(graph)); got != "200" {
		t.Fatal("a go.mod alone without the source", got)
	}
	works("our name without the source", reader, "protected", own+" v1.0.0", "list", "-m", own+"@latest")
	fails("a module that nobody fetched", reader, "all", "off", "502", "mod", "download", "example.test/unseen@v1.0.0")
	source.set(func() { source.down = false })
	time.Sleep(2100 * time.Millisecond)
	fails("the same module afterwards", reader, "all", "off", "404", "mod", "download", "example.test/unseen@v1.0.0")

	source.Lock()
	defer source.Unlock()
	if source.asked {
		t.Fatal("a caller's credential reached the source")
	}
}

// The same through Go's public mirror and checksum database, which the go
// command cannot reach by itself here: every other address goes to a port
// where nothing listens.
func TestGoProxyOfThePublicMirrorWithStockGo(t *testing.T) {
	if publicJourney(t) {
		return
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	// The key that the go command itself carries.
	const key = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	const tenant, archive = "go-public", "rsc.io/quote/@v/v1.5.2.zip"
	f := newReclaimProcesses(t, tenant)
	f.serveTLS("cratectld-go-public")
	anywhere := []string{"0.0.0.0/0", "::/0"}
	repo := store.Repository{Name: "golang", Format: "go", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream:        &upstream.Config{URL: "https://proxy.golang.org/", Networks: anywhere},
		DownloadSources: []upstream.Config{{URL: "https://storage.googleapis.com/proxy-golang-org-prod/", Networks: anywhere, AllowSignedQuery: true}}, Cache: store.CacheSettings{FreshSeconds: 3600, RequireChecksum: true},
		GoChecksumAuthority: &store.GoChecksumAuthority{Endpoint: upstream.Config{URL: "https://sum.golang.org/", Networks: anywhere}, VerifierKey: key,
			InitialCheckpoint: publicRead(t, "https://sum.golang.org/latest", ""), ProofPolicy: &store.GoChecksumProofPolicy{Mode: "retained"}}}}
	if code, out := f.request("POST", "/api/v1/repositories", "create-golang", repo); code != 0 {
		t.Fatal("create", string(out))
	}
	reader := grantActor(t, f.database.OwnerDSN, tenant, "go-reader", "reader")
	home, app := t.TempDir(), t.TempDir()
	netrc := lifecycleFile(t, home, "netrc", []byte("machine "+strings.TrimPrefix(f.url(), "https://")+" login token password "+reader+"\n"))
	lifecycleFile(t, app, "go.mod", []byte("module example.test/app\n\ngo 1.21\n"))
	lifecycleFile(t, app, "main.go", []byte("package main\n\nimport (\n\t\"fmt\"\n\n\t\"rsc.io/quote\"\n)\n\nfunc main() { fmt.Println(quote.Glass()) }\n"))
	run := func(args ...string) string {
		t.Helper()
		out, err := lifecycleClient(t, app, reader, []string{"HOME=" + home, "GOENV=off", "GOWORK=off", "GOFLAGS=-modcacherw", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "CGO_ENABLED=0",
			"GOPROXY=" + f.url() + "/go/golang", "GOPRIVATE=", "GOSUMDB=" + key, "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + f.ca,
			"HTTPS_PROXY=http://127.0.0.1:9", "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1",
			"GOMODCACHE=" + filepath.Join(home, "modcache"), "GOPATH=" + filepath.Join(home, "gopath"), "GOCACHE=" + filepath.Join(home, "buildcache")}, goCLI, args...)
		if err != nil {
			t.Fatal("go", args, err, out)
		}
		return strings.TrimSpace(out)
	}
	run("get", "rsc.io/quote@v1.5.2")
	if out := run("run", "."); !strings.HasSuffix(out, "I can eat glass and it doesn't hurt me.") {
		t.Fatal("go run", out)
	}
	if out := run("list", "-m", "-versions", "rsc.io/quote"); !strings.Contains(out, " v1.5.2") {
		t.Fatal("versions", out)
	}
	// The mirror redirects this one to its storage. It is not in go.mod, so
	// nothing else of it is resolved.
	run("mod", "download", "github.com/aws/aws-sdk-go@v1.55.6")
	if code, body := f.hosted("GET", "/go/golang/"+archive, nil); code != 200 || !bytes.Equal(body, publicRead(t, "https://proxy.golang.org/"+archive, "")) {
		t.Fatal("cratectl served other bytes than the mirror", code)
	}
}
