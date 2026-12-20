//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// maturityFixture is a tenant with a signed OSV snapshot that names no
// fixture package, a scan agent's credential, a reader, and review-required
// proxies whose vulnerability policy holds clean content for a day.
type maturityFixture struct {
	t                                   *testing.T
	p                                   *replicationPair
	private, cli, syft, scanner, reader string
	scanToken                           string
	expect                              func(want int, token, method, target string, body []byte) string
	run                                 func(want bool, program string, args ...string) string
}

func newMaturityFixture(t *testing.T, other string) (*maturityFixture, func()) {
	t.Helper()
	return newMaturityFixtureWith(t, other, false, "npm", "PyPI")
}

// newMaturityFixtureWith serves over TLS when tls is set, and signs one
// unrelated record for each ecosystem named.
func newMaturityFixtureWith(t *testing.T, other string, tls bool, ecosystems ...string) (*maturityFixture, func()) {
	t.Helper()
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	f := &maturityFixture{t: t, syft: syftTool(t), scanner: osvScannerTool(t), private: t.TempDir()}
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	f.cli = filepath.Join(binaries, "cratectl")
	f.run = func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private, "SYFT_CHECK_FOR_APP_UPDATE=false"}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}
	p, done := newReplicationPairWith(t, other, tls)
	f.p = p
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"})
	f.reader = provisionReader(t, p, "maturity-consumer")
	f.scanToken, _ = crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", f.scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.expect = func(want int, token, method, target string, body []byte) string {
		t.Helper()
		headers := []string{"Idempotency-Key", "maturity-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
		if strings.HasPrefix(target, "/api/") && body != nil {
			headers = append(headers, "Content-Type", "application/json")
		}
		w := mavenHTTP(t, p.s, token, method, target, string(body), headers...)
		if w.Code != want {
			t.Fatal(method, target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	// One unrelated record per ecosystem, signed as one snapshot.
	archives := map[string]any{}
	for _, ecosystem := range ecosystems {
		var buffer bytes.Buffer
		z := zip.NewWriter(&buffer)
		record, _ := json.Marshal(map[string]any{"id": "MAL-2026-0001", "modified": "2026-01-01T00:00:00Z", "summary": "An unrelated record",
			"affected": []map[string]any{{"package": map[string]string{"ecosystem": ecosystem, "name": "cratectl-unrelated"}, "versions": []string{"1.0.0"}}}})
		w, err := z.Create("MAL-2026-0001.json")
		if err == nil {
			_, err = w.Write(record)
		}
		if err != nil || z.Close() != nil {
			t.Fatal("feed archive", err)
		}
		f.expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/"+ecosystem+"/all.zip", buffer.Bytes())
		archives[ecosystem] = map[string]string{"path": "osv/v1/" + ecosystem + "/all.zip", "sha256": crypt.Digest(buffer.Bytes())}
	}
	key, public := filepath.Join(f.private, "feed.pem"), filepath.Join(f.private, "feed.pub")
	f.run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	f.run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	f.expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": archives})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(f.private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := f.run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	f.expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)
	return f, done
}

// proxy creates a review-required proxy of an origin, downloading files
// from any further sources named, as files.pythonhosted.org is for PyPI.
func (f *maturityFixture) proxy(repo, format, origin string, downloads ...string) {
	settings := store.RepositorySettings{Upstream: &upstream.Config{URL: origin, Networks: f.p.s.PrivateUpstreamNetworks},
		Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 1}}
	for _, download := range downloads {
		settings.DownloadSources = append(settings.DownloadSources, upstream.Config{URL: download, Networks: f.p.s.PrivateUpstreamNetworks})
	}
	mavenRepositories(f.t, f.p.s, f.p.source, store.Repository{Name: repo, Format: format, Mode: "proxy", Access: "tenant", RequireReview: true, Settings: settings})
}

// policy holds clean content for a day, measured by clock.
func (f *maturityFixture) policy(repo, clock string) {
	f.t.Helper()
	raw, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 10.0, "scanner_actors": []string{"scan-bot"}, "min_age_seconds": 86400, "maturity_clock": clock}})
	f.expect(200, f.p.sourceOwner, "PUT", "/api/v1/repositories/"+repo+"/vulnerability-policy", raw)
}

// assess attaches a stock syft SBOM of each project to its stored path,
// requests the scans and runs the scan agent with stock osv-scanner.
func (f *maturityFixture) assess(repo string, projects map[string]string) {
	f.t.Helper()
	for path, dir := range projects {
		sbom := dir + ".cdx.json"
		f.run(true, f.syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		f.expect(201, f.p.sourceOwner, "PUT", "/api/v1/repositories/"+repo+"/sbom?path="+url.QueryEscape(path), raw)
		body, _ := json.Marshal(map[string]string{"path": path})
		f.expect(202, f.p.sourceOwner, "POST", "/api/v1/repositories/"+repo+"/scans", body)
	}
	tokenFile := filepath.Join(f.private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(f.scanToken), 0600)
	settings := map[string]any{"version": 1, "url": f.p.base, "token_file": tokenFile}
	if f.p.caFile != "" {
		settings["ca_file"] = f.p.caFile
	}
	config, _ := json.Marshal(settings)
	configFile := filepath.Join(f.private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(f.scanner)
	f.run(true, f.cli, "scan-agent", "--config", configFile, "--repository", repo, "--osv-scanner", f.scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw))
}

func (f *maturityFixture) scan(repo, path string) store.Scan {
	f.t.Helper()
	var s store.Scan
	if raw := f.expect(200, f.reader, "GET", "/api/v1/repositories/"+repo+"/scans?path="+url.QueryEscape(path), nil); json.Unmarshal([]byte(raw), &s) != nil {
		f.t.Fatal("scan", path, raw)
	}
	return s
}

// heldFor reports whether a scan holds content for maturity by the clock
// its reason names.
func heldFor(s store.Scan, clock string) bool {
	reasons := strings.Join(s.Reasons, ";")
	return s.Decision == "unassessed" && strings.Contains(reasons, clock) && strings.Contains(reasons, "maturity period")
}

// A maturity period measured from the upstream's publication times: an npm
// origin publishes matured-words 1.0.0 in 2020 and 2.0.0 a minute ago, and a
// review-required cratectl proxy of it holds clean content for a day under
// maturity_clock "published". The proxy lists both versions, never fetched,
// and a first request stores each for review and is refused. After stock
// syft and osv-scanner (through the scan agent) find both clean, 1.0.0 is
// allowed at once and stock npm installs it through the proxy, while 2.0.0
// is held, and npm cannot install it. Measured from the stored time
// instead, the same policy holds both.
func TestNPMProxyMaturityFromUpstreamPublicationTimesWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	f, done := newMaturityFixture(t, "maturity-npm")
	defer done()
	p := f.p
	const name, repo = "matured-words", "npm-mature"
	fresh := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	tarballs := map[string][]byte{
		"1.0.0": npmTarball(t, name, "1.0.0", "module.exports = 'Hello from a matured release'\n"),
		"2.0.0": npmTarball(t, name, "2.0.0", "module.exports = 'Hello from a fresh release'\n"),
	}
	var originBase string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+name {
			versions := map[string]any{}
			for version, data := range tarballs {
				versions[version] = map[string]any{"name": name, "version": version, "main": "index.js", "license": "MIT", "description": "cratectl migration fixture",
					"dist": map[string]any{"tarball": originBase + name + "/-/" + name + "-" + version + ".tgz", "integrity": crypt.Integrity(data), "shasum": crypt.SHA1(data)}}
			}
			packument, _ := json.Marshal(map[string]any{"name": name, "versions": versions, "dist-tags": map[string]string{"latest": "2.0.0"},
				"time": map[string]string{"created": "2020-01-01T00:00:00.000Z", "1.0.0": "2020-01-01T00:00:00.000Z", "2.0.0": fresh.Format("2006-01-02T15:04:05.000Z"), "modified": fresh.Format("2006-01-02T15:04:05.000Z")}})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(packument)
			return
		}
		for version, data := range tarballs {
			if r.URL.Path == "/"+name+"/-/"+name+"-"+version+".tgz" {
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	originBase = origin.URL + "/"
	f.proxy(repo, "npm", originBase)
	f.policy(repo, "published")

	var catalog struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal([]byte(f.expect(200, p.sourceOwner, "GET", "/npm/"+repo+"/"+name, nil)), &catalog); err != nil || len(catalog.Versions) != 2 {
		t.Fatal("proxied packument", err, catalog)
	}
	paths, projects := map[string]string{}, map[string]string{}
	for version, entry := range catalog.Versions {
		u, err := url.Parse(entry.Dist.Tarball)
		if err != nil {
			t.Fatal(err)
		}
		if w := mavenHTTP(t, p.s, f.reader, "GET", u.Path, ""); w.Code != 403 {
			t.Fatal("the first request of an unassessed tarball was not refused for review", version, w.Code, w.Body.String())
		}
		// The served URL routes through the member; the stored path is the
		// source key's.
		local := store.NPMBlobPath(name, strings.TrimSuffix(filepath.Base(u.Path), ".tgz"))
		if _, err := p.s.DB.ArtifactState(context.Background(), p.source, repo, local); err != nil {
			t.Fatal("the first request did not store", version, local, err)
		}
		dir := filepath.Join(f.private, "npm-project-"+version)
		npmProject(t, dir, map[string]string{name: version})
		paths[version], projects[local] = local, dir
	}
	f.assess(repo, projects)
	if s := f.scan(repo, paths["1.0.0"]); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a version published in 2020 was held", s.Decision, s.Reasons)
	}
	if s := f.scan(repo, paths["2.0.0"]); !heldFor(s, "published upstream") {
		t.Fatal("a version published a minute ago was not held for maturity", s.Decision, s.Reasons)
	}

	homes := 0
	install := func(version string) (string, error) {
		homes++
		home, dir := filepath.Join(f.private, "home", strconv.Itoa(homes)), filepath.Join(f.private, "app", strconv.Itoa(homes))
		registry := p.base + "/npm/" + repo + "/"
		host := strings.TrimPrefix(strings.TrimPrefix(p.base, "http://"), "https://")
		manifest, _ := json.Marshal(map[string]any{"name": "cratectl-maturity", "version": "1.0.0", "private": true, "dependencies": map[string]string{name: version}})
		if os.MkdirAll(home, 0700) != nil || os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry="+registry+"\n//"+host+"/npm/"+repo+"/:_authToken="+f.reader+"\naudit=false\nfund=false\nupdate-notifier=false\n"), 0600) != nil {
			t.Fatal("npm project")
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, "install", "--no-package-lock", "--cache", filepath.Join(home, "cache"), "--userconfig", filepath.Join(home, ".npmrc"))
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "npm_config_registry=" + registry}
		err := cmd.Run()
		if err == nil {
			got, readErr := os.ReadFile(filepath.Join(dir, "node_modules", name, "package.json"))
			if readErr != nil || !strings.Contains(string(got), `"version":"`+version+`"`) {
				t.Fatal("installed package", version, readErr, string(got))
			}
		}
		return out.String(), err
	}
	if out, err := install("1.0.0"); err != nil {
		t.Fatal("npm install of the matured version", err, out)
	}
	if out, err := install("2.0.0"); err == nil {
		t.Fatal("npm installed a version within its maturity period", out)
	}

	// Measured from the stored time, the same period holds both versions.
	f.policy(repo, "stored")
	if s := f.scan(repo, paths["1.0.0"]); !heldFor(s, "stored ") {
		t.Fatal("the stored clock did not hold the version", s.Decision, s.Reasons)
	}
	if out, err := install("1.0.0"); err == nil {
		t.Fatal("npm installed a version the stored clock holds", out)
	}
}

// The same with a PyPI origin's JSON simple index and its upload times
// (PEP 700): matured-words 1.0 was uploaded in 2020 and 2.0 a minute ago.
// The review-required proxy lists both files, never fetched, and stores each
// for review on its first request. After both are found clean, stock pip
// installs 1.0 through the proxy and cannot install 2.0, which is held; the
// stored clock holds 1.0 too.
func TestPyPIProxyMaturityFromUpstreamUploadTimesWithStockPip(t *testing.T) {
	root, _ := filepath.Abs("../..")
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	pip := filepath.Join(venv, "pip")
	if found, err := exec.LookPath("twine"); err == nil {
		venv = filepath.Dir(found)
		pip = filepath.Join(venv, "pip")
	}
	if _, err := os.Stat(pip); err != nil {
		t.Fatal("stock pip is required; integration never silently skips", err)
	}
	f, done := newMaturityFixture(t, "maturity-pypi")
	defer done()
	p := f.p
	const name, repo = "matured-words", "pypi-mature"
	fresh := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	type wheel struct {
		filename, uploaded string
		data               []byte
	}
	wheels := map[string]wheel{}
	for version, uploaded := range map[string]string{"1.0": "2020-01-01T00:00:00.000000Z", "2.0": fresh.Format("2006-01-02T15:04:05.000000Z")} {
		filename, data := pythonWheel(t, "matured_words", version, "Requires-Python: >=3.8", "GREETING = 'Hello from release "+version+"'\n")
		wheels[version] = wheel{filename, uploaded, data}
	}
	var originBase string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/simple/"+name+"/" {
			files := []map[string]any{}
			for _, wh := range wheels {
				files = append(files, map[string]any{"filename": wh.filename, "url": originBase + "files/" + wh.filename, "hashes": map[string]string{"sha256": crypt.Digest(wh.data)},
					"requires-python": ">=3.8", "size": len(wh.data), "upload-time": wh.uploaded})
			}
			index, _ := json.Marshal(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": name, "files": files})
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_, _ = w.Write(index)
			return
		}
		for _, wh := range wheels {
			if r.URL.Path == "/files/"+wh.filename {
				_, _ = w.Write(wh.data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	originBase = origin.URL + "/"
	f.proxy(repo, "pypi", originBase+"simple/", originBase+"files/")
	f.policy(repo, "published")

	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/pypi/"+repo+"/simple/"+name+"/", "", "Accept", "application/vnd.pypi.simple.v1+json")
	var index struct {
		Files []struct {
			Filename string `json:"filename"`
			URL      string `json:"url"`
		} `json:"files"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &index) != nil || len(index.Files) != 2 {
		t.Fatal("proxied index", w.Code, w.Body.String())
	}
	paths, projects := map[string]string{}, map[string]string{}
	for _, file := range index.Files {
		u, err := url.Parse(file.URL)
		if err != nil {
			t.Fatal(err)
		}
		version := strings.Split(file.Filename, "-")[1]
		if w := mavenHTTP(t, p.s, f.reader, "GET", u.Path, ""); w.Code != 403 {
			t.Fatal("the first request of an unassessed file was not refused for review", file.Filename, w.Code, w.Body.String())
		}
		parts := strings.Split(u.Path, "/")
		local := store.PythonBlobPath(name, parts[len(parts)-2], file.Filename)
		if _, err := p.s.DB.ArtifactState(context.Background(), p.source, repo, local); err != nil {
			t.Fatal("the first request did not store", file.Filename, u.Path, local, err)
		}
		dir := filepath.Join(f.private, "pypi-project-"+version)
		if os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(name+"=="+version+"\n"), 0600) != nil {
			t.Fatal("requirements")
		}
		paths[version], projects[local] = local, dir
	}
	f.assess(repo, projects)
	if s := f.scan(repo, paths["1.0"]); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a file uploaded in 2020 was held", s.Decision, s.Reasons)
	}
	if s := f.scan(repo, paths["2.0"]); !heldFor(s, "published upstream") {
		t.Fatal("a file uploaded a minute ago was not held for maturity", s.Decision, s.Reasons)
	}
	installs := 0
	install := func(version string) (string, error) {
		installs++
		index, _ := url.Parse(p.base + "/pypi/" + repo + "/simple/")
		index.User = url.UserPassword("token", f.reader)
		var out bytes.Buffer
		cmd := exec.Command(pip, "install", "--no-cache-dir", "--target", filepath.Join(f.private, "site-"+strconv.Itoa(installs)), "--index-url", index.String(), name+"=="+version)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.Env = []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + f.private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1"}
		err := cmd.Run()
		return out.String(), err
	}
	if out, err := install("1.0"); err != nil {
		t.Fatal("pip install of the matured version", err, out)
	}
	if out, err := install("2.0"); err == nil {
		t.Fatal("pip installed a file within its maturity period", out)
	}
	f.policy(repo, "stored")
	if s := f.scan(repo, paths["1.0"]); !heldFor(s, "stored ") {
		t.Fatal("the stored clock did not hold the file", s.Decision, s.Reasons)
	}
	if out, err := install("1.0"); err == nil {
		t.Fatal("pip installed a file the stored clock holds", out)
	}
}

// The same with a crates.io-style sparse registry and its index entries'
// pubtime: matured-words 1.0.0, packaged by stock cargo, was published in
// 2020 and 2.0.0 a minute ago. The review-required proxy lists both
// versions, never fetched, and stores each for review on its first
// download, which is refused. After stock syft and osv-scanner find both
// clean, stock cargo fetches 1.0.0 through the proxy and cannot resolve
// 2.0.0, which is held; measured from the stored time, 1.0.0 is held too.
func TestCargoProxyMaturityFromUpstreamPublicationTimesWithStockCargo(t *testing.T) {
	root, _ := filepath.Abs("../..")
	toolchain := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin")
	cargoCLI := filepath.Join(toolchain, "cargo")
	if _, err := os.Stat(cargoCLI); err != nil {
		if cargoCLI, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
		toolchain = filepath.Dir(cargoCLI)
	}
	rustup := os.Getenv("RUSTUP_HOME")
	if home, err := os.UserHomeDir(); rustup == "" && err == nil {
		rustup = filepath.Join(home, ".rustup")
	}
	if _, err := os.Stat(rustup); err != nil {
		rustup = ""
	}
	f, done := newMaturityFixtureWith(t, "maturity-cargo", true, "crates.io")
	defer done()
	p := f.p
	const name, repo = "matured-words", "cargo-mature"
	private := t.TempDir()
	cargoEnv := func(home string, extra ...string) []string {
		env := []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + private, "CARGO_HOME=" + home, "CARGO_TERM_COLOR=never",
			"CARGO_HTTP_CAINFO=" + p.caFile, "NO_PROXY=*", "no_proxy=*"}
		if rustup != "" {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		return append(env, extra...)
	}
	run := func(env []string, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cargoCLI, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	if version, err := run(cargoEnv(filepath.Join(private, "version-home")), private, "--version"); err != nil {
		t.Fatal("cargo --version", err, version)
	} else {
		t.Logf("stock %s", strings.TrimSpace(version))
	}
	versions := []string{"1.0.0", "2.0.0"}
	crates := map[string][]byte{}
	for _, version := range versions {
		dir := filepath.Join(private, "src", name+"-"+version)
		write(filepath.Join(dir, "Cargo.toml"), "[package]\nname = \""+name+"\"\nversion = \""+version+"\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl maturity fixture\"\n")
		write(filepath.Join(dir, "src", "lib.rs"), "// Inert maturity fixture "+version+".\n")
		target := filepath.Join(dir, "target")
		if out, err := run(cargoEnv(filepath.Join(private, "package-home-"+version), "CARGO_TARGET_DIR="+target), dir, "package", "--no-verify", "--allow-dirty", "--offline"); err != nil {
			t.Fatal("cargo package", version, err, out)
		}
		packaged, _ := filepath.Glob(filepath.Join(target, "package", "*", name+"-"+version+".crate"))
		if direct := filepath.Join(target, "package", name+"-"+version+".crate"); len(packaged) == 0 {
			packaged = []string{direct}
		}
		crates[version] = mustRead(t, packaged[0])
	}
	fresh := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	published := map[string]string{"1.0.0": "2020-01-01T00:00:00Z", "2.0.0": fresh.Format(time.RFC3339)}
	var originBase string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index/config.json":
			_ = json.NewEncoder(w).Encode(map[string]string{"dl": originBase + "index/crates", "api": strings.TrimSuffix(originBase, "/")})
			return
		case "/index/ma/tu/" + name:
			for _, version := range versions {
				line, _ := json.Marshal(map[string]any{"name": name, "vers": version, "deps": []any{}, "cksum": crypt.Digest(crates[version]),
					"features": map[string]any{}, "yanked": false, "pubtime": published[version]})
				_, _ = w.Write(append(line, '\n'))
			}
			return
		}
		for _, version := range versions {
			if r.URL.Path == "/index/crates/"+name+"/"+version+"/download" {
				_, _ = w.Write(crates[version])
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	originBase = origin.URL + "/"
	f.proxy(repo, "cargo", originBase+"index/")
	f.policy(repo, "published")

	// Cargo sends its token as the whole Authorization header.
	if w := mavenHTTP(t, p.s, f.reader, "GET", "/cargo/"+repo+"/index/ma/tu/"+name, "", "Authorization", f.reader); w.Code != 200 || strings.Count(w.Body.String(), `"vers":`) != 2 {
		t.Fatal("the review-required proxy did not list both never-fetched versions", w.Code, w.Body.String())
	}
	paths, projects := map[string]string{}, map[string]string{}
	for _, version := range versions {
		if w := mavenHTTP(t, p.s, f.reader, "GET", "/cargo/"+repo+"/download/"+name+"/"+version, "", "Authorization", f.reader); w.Code != 403 {
			t.Fatal("the first download of an unassessed crate was not refused for review", version, w.Code, w.Body.String())
		}
		local, err := store.CargoProxyPath(name, version)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.s.DB.ArtifactState(context.Background(), p.source, repo, local); err != nil {
			t.Fatal("the first download did not store", version, local, err)
		}
		dir := filepath.Join(f.private, "cargo-project-"+version)
		write(filepath.Join(dir, "Cargo.lock"), "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \""+name+
			"\"\nversion = \""+version+"\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \""+crypt.Digest(crates[version])+"\"\n")
		paths[version], projects[local] = local, dir
	}
	f.assess(repo, projects)
	if s := f.scan(repo, paths["1.0.0"]); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a version published in 2020 was held", s.Decision, s.Reasons)
	}
	if s := f.scan(repo, paths["2.0.0"]); !heldFor(s, "published upstream") {
		t.Fatal("a version published a minute ago was not held for maturity", s.Decision, s.Reasons)
	}

	homes := 0
	fetch := func(version string) (string, error) {
		t.Helper()
		homes++
		home, app := filepath.Join(private, "home", strconv.Itoa(homes)), filepath.Join(private, "app", strconv.Itoa(homes))
		index, _ := json.Marshal("sparse+" + p.base + "/cargo/" + repo + "/index/")
		write(filepath.Join(home, "config.toml"), "[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.mature]\nindex = "+string(index)+"\n")
		write(filepath.Join(app, "Cargo.toml"), "[package]\nname = \"maturity-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n"+name+" = { version = \"="+version+"\", registry = \"mature\" }\n")
		write(filepath.Join(app, "src", "lib.rs"), "// Inert consumer.\n")
		out, err := run(cargoEnv(home, "CARGO_REGISTRIES_MATURE_TOKEN="+f.reader, "CARGO_TARGET_DIR="+filepath.Join(app, "target")), app, "fetch")
		if err == nil {
			cached, _ := filepath.Glob(filepath.Join(home, "registry", "cache", "*", name+"-"+version+".crate"))
			if len(cached) != 1 || !bytes.Equal(mustRead(t, cached[0]), crates[version]) {
				t.Fatal("cargo fetched other bytes", version, cached)
			}
		}
		return out, err
	}
	if out, err := fetch("1.0.0"); err != nil {
		t.Fatal("cargo fetch of the matured version", err, out)
	}
	if out, err := fetch("2.0.0"); err == nil {
		t.Fatal("cargo fetched a version within its maturity period", out)
	}

	// Measured from the stored time, the same period holds both versions.
	f.policy(repo, "stored")
	if s := f.scan(repo, paths["1.0.0"]); !heldFor(s, "stored ") {
		t.Fatal("the stored clock did not hold the version", s.Decision, s.Reasons)
	}
	if out, err := fetch("1.0.0"); err == nil {
		t.Fatal("cargo fetched a version the stored clock holds", out)
	}
}

// The same with a RubyGems origin, whose compact index states no times: the
// proxy reads them from the versions API rubygems.org serves
// (api/v1/versions/NAME.json). matured-words 1.0.0 was published in 2020 and
// 2.0.0 a minute ago, both built with stock gem. The review-required proxy
// lists both, never fetched, and stores each for review on its first
// request. After both are found clean, stock gem installs 1.0.0 through the
// proxy and cannot install 2.0.0, which is held; the stored clock holds
// 1.0.0 too.
func TestRubyGemsProxyMaturityFromUpstreamPublicationTimesWithStockGem(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	f, done := newMaturityFixtureWith(t, "maturity-rubygems", false, "RubyGems")
	defer done()
	p := f.p
	const name, repo = "matured-words", "gems-mature"
	ctx := context.Background()
	gem := func(home, dir string, want bool, args ...string) string {
		t.Helper()
		if os.MkdirAll(home, 0700) != nil || os.MkdirAll(dir, 0700) != nil {
			t.Fatal("gem directories")
		}
		var out bytes.Buffer
		cmd := exec.Command(gemTool, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*",
			"GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
		if err := cmd.Run(); (err == nil) != want {
			t.Fatal("gem", args, err, out.String())
		}
		return out.String()
	}
	builder := filepath.Join(f.private, "home", "builder")
	archives := map[string][]byte{}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		dir := filepath.Join(f.private, "gem-source", version)
		os.MkdirAll(filepath.Join(dir, "lib"), 0700)
		os.WriteFile(filepath.Join(dir, "lib", "matured_words.rb"), []byte("module MaturedWords\n  VERSION = \""+version+"\"\nend\n"), 0600)
		os.WriteFile(filepath.Join(dir, name+".gemspec"), []byte(`Gem::Specification.new do |s|
  s.name = "`+name+`"; s.version = "`+version+`"; s.summary = "cratectl maturity fixture"; s.authors = ["Owned platform"]
  s.files = ["lib/matured_words.rb"]; s.license = "MIT"
end
`), 0600)
		gem(builder, dir, true, "build", name+".gemspec")
		raw, err := os.ReadFile(filepath.Join(dir, name+"-"+version+".gem"))
		if err != nil {
			t.Fatal(err)
		}
		archives[version] = raw
	}
	line := func(version string) string {
		t.Helper()
		spec, err := rubygem.Inspect(ctx, bytes.NewReader(archives[version]), int64(len(archives[version])))
		if err != nil {
			t.Fatal(version, err)
		}
		return spec.CompactInfoLine(crypt.Digest(archives[version]))
	}
	info := "---\n" + line("1.0.0") + line("2.0.0")
	md5 := crypt.CompatibilityHash("md5")
	md5.Write([]byte(info))
	versions := "created_at: 2026-12-04T00:00:00Z\n---\n" + name + " 1.0.0,2.0.0 " + hex.EncodeToString(md5.Sum(nil)) + "\n"
	fresh := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	published, _ := json.Marshal([]map[string]string{{"number": "2.0.0", "platform": "ruby", "created_at": fresh.Format("2006-01-02T15:04:05.000Z")},
		{"number": "1.0.0", "platform": "ruby", "created_at": "2020-01-01T00:00:00.000Z"}})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			_, _ = w.Write([]byte(versions))
		case "/info/" + name:
			_, _ = w.Write([]byte(info))
		case "/api/v1/versions/" + name + ".json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(published)
		default:
			for version, data := range archives {
				if r.URL.Path == "/gems/"+name+"-"+version+".gem" {
					_, _ = w.Write(data)
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	f.proxy(repo, store.RubyGemsFormat, origin.URL+"/")
	f.policy(repo, "published")

	// Both releases are listed, never fetched; the first request of each
	// stores it for review and is refused.
	if w := mavenHTTP(t, p.s, f.reader, "GET", "/rubygems/"+repo+"/info/"+name, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "\n1.0.0 ") || !strings.Contains(w.Body.String(), "\n2.0.0 ") {
		t.Fatal("the review proxy did not list releases never stored", w.Code, w.Body.String())
	}
	paths, projects := map[string]string{}, map[string]string{}
	for version, data := range archives {
		if w := mavenHTTP(t, p.s, f.reader, "GET", "/rubygems/"+repo+"/gems/"+name+"-"+version+".gem", ""); w.Code != 403 {
			t.Fatal("the first request of an unassessed gem was not refused for review", version, w.Code, w.Body.String())
		}
		local := rubygem.PinnedPath(rubygem.NameTuple{Name: name, Version: version}, crypt.Digest(data))
		if _, err := p.s.DB.ArtifactState(ctx, p.source, repo, local); err != nil {
			t.Fatal("the first request did not store", version, local, err)
		}
		dir := filepath.Join(f.private, "gem-project-"+version)
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte("GEM\n  remote: https://rubygems.org/\n  specs:\n    "+name+" ("+version+")\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  "+name+" (= "+version+")\n"), 0600)
		paths[version], projects[local] = local, dir
	}
	f.assess(repo, projects)
	// The versions index is metadata, served under review: stock gem needs it
	// to use the compact index. It withholds 2.0.0, stored for review and
	// held for its maturity, as the info file does (ADR 0217).
	if w := mavenHTTP(t, p.s, f.reader, "GET", "/rubygems/"+repo+"/versions", ""); w.Code != 200 || w.Body.String() != strings.Replace(versions, " 1.0.0,2.0.0 ", " 1.0.0 ", 1) {
		t.Fatal("the review proxy's versions index", w.Code, w.Body.String())
	}
	if s := f.scan(repo, paths["1.0.0"]); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a release published in 2020 was held", s.Decision, s.Reasons)
	}
	if s := f.scan(repo, paths["2.0.0"]); !heldFor(s, "published upstream") {
		t.Fatal("a release published a minute ago was not held for maturity", s.Decision, s.Reasons)
	}

	homes := 0
	source, err := url.Parse(p.base + "/rubygems/" + repo + "/")
	if err != nil {
		t.Fatal(err)
	}
	source.User = url.UserPassword("reader", f.reader)
	install := func(version string, want bool) string {
		t.Helper()
		homes++
		home := filepath.Join(f.private, "home", "consumer-"+strconv.Itoa(homes))
		out := gem(home, home, want, "install", name, "--version", version, "--clear-sources", "--source", source.String(), "--no-document")
		if want && !strings.Contains(out, "Successfully installed "+name+"-"+version) {
			t.Fatal("gem install output", version, out)
		}
		return out
	}
	install("1.0.0", true)
	install("2.0.0", false)

	// Measured from the stored time, the same period holds 1.0.0.
	f.policy(repo, "stored")
	if s := f.scan(repo, paths["1.0.0"]); !heldFor(s, "stored ") {
		t.Fatal("the stored clock did not hold the release", s.Decision, s.Reasons)
	}
	install("1.0.0", false)
}

// The same with a NuGet origin, whose flat container states no times: the
// proxy reads each version's registration leaf ({RegistrationsBaseUrl}/
// {id}/{version}.json), whose published time nuget.org states, from the
// registration resource it is configured with. Matured.Words 1.0.0 was
// published in 2020 and 2.0.0 a minute ago. The review-required proxy lists
// both, never fetched, and stores each for review on its first request.
// After both are found clean, stock dotnet restores 1.0.0 through the proxy
// and cannot restore 2.0.0, which is held; the stored clock holds 1.0.0 too.
func TestNuGetProxyMaturityFromUpstreamPublicationTimesWithStockDotnet(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// The project's pinned SDK locally; the runner's stock SDK on CI.
	dotnet := filepath.Join(root, ".cache/cratectl-dotnet-sdk-10.0.403/install/dotnet")
	if _, err := os.Stat(dotnet); err != nil {
		if dotnet, err = exec.LookPath("dotnet"); err != nil {
			t.Fatal("stock dotnet is required; integration never silently skips", err)
		}
	}
	f, done := newMaturityFixtureWith(t, "maturity-nuget", false, "NuGet")
	defer done()
	p := f.p
	const id, repo = "Matured.Words", "nuget-mature"
	key := strings.ToLower(id)
	packages := map[string][]byte{"1.0.0": nugetPackage(t, id, "1.0.0", "", "A matured release.\n"), "2.0.0": nugetPackage(t, id, "2.0.0", "", "A fresh release.\n")}
	published := map[string]string{"1.0.0": "2020-01-01T00:00:00+00:00", "2.0.0": time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000+00:00")}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/flat/"+key+"/index.json" {
			_, _ = w.Write([]byte(`{"versions":["1.0.0","2.0.0"]}`))
			return
		}
		for version, data := range packages {
			switch r.URL.Path {
			case "/flat/" + key + "/" + version + "/" + key + "." + version + ".nupkg":
				_, _ = w.Write(data)
				return
			case "/registration/" + key + "/" + version + ".json":
				w.Header().Set("Content-Type", "application/json")
				leaf, _ := json.Marshal(map[string]any{"@id": "http://" + r.Host + r.URL.Path, "listed": true, "published": published[version],
					"packageContent": "http://" + r.Host + "/flat/" + key + "/" + version + "/" + key + "." + version + ".nupkg"})
				_, _ = w.Write(leaf)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	networks := p.s.PrivateUpstreamNetworks
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "nuget", Mode: "proxy", Access: "tenant", RequireReview: true,
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/flat/", Networks: networks},
			NuGetRegistration: &upstream.Config{URL: origin.URL + "/registration/", Networks: networks},
			Cache:             store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 1}}})
	f.policy(repo, "published")

	// Both versions are listed, never fetched; the first request of each
	// stores it for review and is refused.
	flat := "/nuget/" + repo + "/flat/" + key + "/"
	if w := mavenHTTP(t, p.s, f.reader, "GET", flat+"index.json", ""); w.Code != 200 || w.Body.String() != `{"versions":["1.0.0","2.0.0"]}` {
		t.Fatal("the review proxy did not list versions never stored", w.Code, w.Body.String())
	}
	paths, projects := map[string]string{}, map[string]string{}
	for version := range packages {
		if w := mavenHTTP(t, p.s, f.reader, "GET", flat+version+"/"+key+"."+version+".nupkg", ""); w.Code != 403 {
			t.Fatal("the first request of an unassessed package was not refused for review", version, w.Code, w.Body.String())
		}
		local := store.NuGetPath(key, version)
		if _, err := p.s.DB.ArtifactState(context.Background(), p.source, repo, local); err != nil {
			t.Fatal("the first request did not store", version, local, err)
		}
		dir := filepath.Join(f.private, "nuget-project-"+version)
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, "packages.lock.json"), []byte(`{"version":1,"dependencies":{"net10.0":{"`+id+`":{"type":"Direct","requested":"[`+version+
			`]","resolved":"`+version+`","contentHash":"`+strings.TrimPrefix(crypt.Integrity(packages[version]), "sha512-")+`"}}}}`), 0600)
		paths[version], projects[local] = local, dir
	}
	f.assess(repo, projects)
	if s := f.scan(repo, paths["1.0.0"]); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a version published in 2020 was held", s.Decision, s.Reasons)
	}
	if s := f.scan(repo, paths["2.0.0"]); !heldFor(s, "published upstream") {
		t.Fatal("a version published a minute ago was not held for maturity", s.Decision, s.Reasons)
	}

	private := filepath.Join(f.private, "dotnet")
	env := []string{"PATH=" + filepath.Dir(dotnet) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "DOTNET_CLI_HOME=" + filepath.Join(private, "home"),
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1", "NUGET_AUDIT_MODE=direct", "NO_PROXY=*", "no_proxy=*",
		"MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0"}
	config := filepath.Join(private, "NuGet.Config")
	if os.MkdirAll(private, 0700) != nil || os.WriteFile(config, []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+
		p.base+`/nuget/`+repo+`/index.json" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" />`+
		`<add key="ClearTextPassword" value="`+f.reader+`" /></cratectl></packageSourceCredentials></configuration>`), 0600) != nil {
		t.Fatal("NuGet.Config")
	}
	restores := 0
	restore := func(version string) (string, error) {
		t.Helper()
		restores++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(restores))
		project := filepath.Join(dir, "Owned.csproj")
		if os.MkdirAll(dir, 0700) != nil || os.WriteFile(project, []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>`+
			`<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><PackageReference Include="`+id+`" Version="[`+version+`]" /></ItemGroup></Project>`), 0600) != nil {
			t.Fatal("project")
		}
		packageRoot := filepath.Join(dir, "packages")
		var out bytes.Buffer
		cmd := exec.Command(dotnet, "restore", project, "--configfile", config, "--packages", packageRoot, "--no-http-cache", "--force", "--verbosity", "minimal")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append(append([]string{}, env...), "NUGET_PACKAGES="+packageRoot, "NUGET_HTTP_CACHE_PATH="+filepath.Join(dir, "http-cache"))
		err := cmd.Run()
		if err == nil {
			got, readErr := os.ReadFile(filepath.Join(packageRoot, key, version, key+"."+version+".nupkg"))
			if readErr != nil || !bytes.Equal(got, packages[version]) {
				t.Fatal("restored package bytes", version, readErr)
			}
		}
		return out.String(), err
	}
	if out, err := restore("1.0.0"); err != nil {
		t.Fatal("dotnet restore of the matured version", err, out)
	}
	if out, err := restore("2.0.0"); err == nil {
		t.Fatal("dotnet restored a version within its maturity period", out)
	}

	// Measured from the stored time, the same period holds 1.0.0.
	f.policy(repo, "stored")
	if s := f.scan(repo, paths["1.0.0"]); !heldFor(s, "stored ") {
		t.Fatal("the stored clock did not hold the version", s.Decision, s.Reasons)
	}
	if out, err := restore("1.0.0"); err == nil {
		t.Fatal("dotnet restored a version the stored clock holds", out)
	}
}
