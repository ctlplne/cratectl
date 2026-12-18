//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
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
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A maturity period measured from the upstream's publication times: an npm
// origin publishes matured-words 1.0.0 in 2020 and 2.0.0 a minute ago, and a
// review-required cratectl proxy of it holds clean content for a day under
// maturity_clock "published". After stock syft and osv-scanner (through the
// scan agent) find both clean, 1.0.0 is allowed at once and stock npm
// installs it through the proxy, while 2.0.0 is held, and npm cannot install
// it. Measured from the stored time instead, the same policy holds both.
func TestNPMProxyMaturityFromUpstreamPublicationTimesWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner := syftTool(t), osvScannerTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	private := t.TempDir()
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false"}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}

	// The origin: matured-words 1.0.0, published in 2020, and 2.0.0,
	// published a minute ago.
	const name = "matured-words"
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

	p, done := newReplicationPair(t, "maturity-upstream")
	defer done()
	const repo = "npm-mature"
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: repo, Format: "npm", Mode: "proxy", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originBase, Networks: p.s.PrivateUpstreamNetworks},
				Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 1}}})
	reader := provisionReader(t, p, "npm-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		headers := []string{"Idempotency-Key", "maturity-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
		if !strings.HasPrefix(target, "/r/") && !strings.HasPrefix(target, "/npm/") && body != nil {
			headers = append(headers, "Content-Type", "application/json")
		}
		w := mavenHTTP(t, p.s, token, method, target, string(body), headers...)
		if w.Code != want {
			t.Fatal(method, target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}

	// A signed OSV snapshot that names no fixture package.
	var feedZip bytes.Buffer
	z := zip.NewWriter(&feedZip)
	record, _ := json.Marshal(map[string]any{"id": "MAL-2026-0001", "modified": "2026-01-01T00:00:00Z", "summary": "An unrelated record",
		"affected": []map[string]any{{"package": map[string]string{"ecosystem": "npm", "name": "cratectl-unrelated"}, "versions": []string{"1.0.0"}}}})
	if w, err := z.Create("MAL-2026-0001.json"); err != nil || func() error { _, err := w.Write(record); return err }() != nil || z.Close() != nil {
		t.Fatal("feed archive", err)
	}
	archive := feedZip.Bytes()
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/npm/all.zip", archive)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": map[string]any{"npm": map[string]string{"path": "osv/v1/npm/all.zip", "sha256": crypt.Digest(archive)}}})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)
	policy := func(clock string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 10.0, "scanner_actors": []string{"scan-bot"}, "min_age_seconds": 86400, "maturity_clock": clock}})
		expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/"+repo+"/vulnerability-policy", raw)
	}
	policy("published")

	// Review offers versions never fetched, so a first request brings each
	// version's bytes into review; review refuses them until assessed.
	var catalog struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal([]byte(expect(200, p.sourceOwner, "GET", "/npm/"+repo+"/"+name, nil)), &catalog); err != nil || len(catalog.Versions) != 2 {
		t.Fatal("proxied packument", err, catalog)
	}
	paths := map[string]string{}
	for version, entry := range catalog.Versions {
		u, err := url.Parse(entry.Dist.Tarball)
		if err != nil {
			t.Fatal(err)
		}
		// The served URL routes through the member; the stored path is the
		// source key's.
		local := store.NPMBlobPath(name, strings.TrimSuffix(filepath.Base(u.Path), ".tgz"))
		if w := mavenHTTP(t, p.s, reader, "GET", u.Path, ""); w.Code == 200 {
			t.Fatal("an unassessed tarball was served", version)
		}
		if _, err := p.s.DB.ArtifactState(context.Background(), p.source, repo, local); err != nil {
			t.Fatal("the proxy did not cache", version, local, err)
		}
		paths[version] = local
	}
	for version, local := range paths {
		dir := filepath.Join(private, "project-"+version)
		npmProject(t, dir, map[string]string{name: version})
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/"+repo+"/sbom?path="+url.QueryEscape(local), raw)
		body, _ := json.Marshal(map[string]string{"path": local})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/"+repo+"/scans", body)
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	run(true, cli, "scan-agent", "--config", configFile, "--repository", repo, "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw))
	scan := func(version string) store.Scan {
		t.Helper()
		var s store.Scan
		if raw := expect(200, reader, "GET", "/api/v1/repositories/"+repo+"/scans?path="+url.QueryEscape(paths[version]), nil); json.Unmarshal([]byte(raw), &s) != nil {
			t.Fatal("scan", version, raw)
		}
		return s
	}
	if s := scan("1.0.0"); s.Decision != "allowed" || len(s.Findings) != 0 {
		t.Fatal("a version published in 2020 was held", s.Decision, s.Reasons)
	}
	if s := scan("2.0.0"); s.Decision != "unassessed" || !strings.Contains(strings.Join(s.Reasons, ";"), "published upstream") || !strings.Contains(strings.Join(s.Reasons, ";"), "maturity period") {
		t.Fatal("a version published a minute ago was not held for maturity", s.Decision, s.Reasons)
	}

	// Stock npm installs the matured version and cannot install the fresh one.
	homes := 0
	install := func(version string) (string, error) {
		homes++
		home, dir := filepath.Join(private, "home", strconv.Itoa(homes)), filepath.Join(private, "app", strconv.Itoa(homes))
		registry := p.base + "/npm/" + repo + "/"
		host := strings.TrimPrefix(strings.TrimPrefix(p.base, "http://"), "https://")
		manifest, _ := json.Marshal(map[string]any{"name": "cratectl-maturity", "version": "1.0.0", "private": true, "dependencies": map[string]string{name: version}})
		if os.MkdirAll(home, 0700) != nil || os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".npmrc"), []byte("registry="+registry+"\n//"+host+"/npm/"+repo+"/:_authToken="+reader+"\naudit=false\nfund=false\nupdate-notifier=false\n"), 0600) != nil {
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
	policy("stored")
	if s := scan("1.0.0"); s.Decision != "unassessed" || !strings.Contains(strings.Join(s.Reasons, ";"), "stored ") {
		t.Fatal("the stored clock did not hold the version", s.Decision, s.Reasons)
	}
	if out, err := install("1.0.0"); err == nil {
		t.Fatal("npm installed a version the stored clock holds", out)
	}
}
