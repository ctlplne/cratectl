//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
)

// Stock syft in the scan agent generates SBOMs for packages published
// without one. The agent reads each package's verified bytes, unpacks them
// without running anything in its isolated directory, has syft catalog
// them, attaches the CycloneDX and SPDX SBOMs to the artifact and scans
// with stock osv-scanner. An npm package that a signed advisory names is denied with
// the advisory as evidence. A Python wheel the advisories do not name is
// allowed. A file in which syft finds no package fails its scan and stays
// held, rather than counting as clean, and gets no SBOM.
func TestScanAgentGeneratesSBOMsWithStockSyft(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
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
	p, done := newReplicationPair(t, "sbom-generation-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "sbom-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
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
	calls := 0
	call := func(token, method, target string, body []byte) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: sbom-generation-"+strconv.Itoa(calls)+"\n"), 0600)
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "b"+strconv.Itoa(calls))
			os.WriteFile(file, body, 0600)
			if method == "PUT" && strings.HasPrefix(target, "/r/") {
				args = append(args, "--upload-file", file)
			} else {
				args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		code, out := call(token, method, target, body)
		if code != want {
			t.Fatal(method, target, code, want, out)
		}
		return out
	}

	// Signed intelligence: a malicious-package advisory for npm's
	// evil-widget, and an unrelated PyPI record.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archives := map[string]any{}
	for ecosystem, record := range map[string]string{
		"npm":  `{"schema_version":"1.6.0","id":"MAL-2099-0002","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture: malicious code in evil-widget","affected":[{"package":{"ecosystem":"npm","name":"evil-widget"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		"PyPI": `{"schema_version":"1.6.0","id":"MAL-2099-0003","modified":"2026-12-01T00:00:00Z","summary":"an unrelated record","affected":[{"package":{"ecosystem":"PyPI","name":"cratectl-unrelated"},"versions":["1.0"]}]}`,
	} {
		archive := osvArchive(t, record)
		expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/"+ecosystem+"/all.zip", archive)
		archives[ecosystem] = map[string]string{"path": "osv/v1/" + ecosystem + "/all.zip", "sha256": crypt.Digest(archive)}
	}
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": archives})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)

	packages := map[string]struct {
		bytes       []byte
		want, check string
		purl        string
	}{
		"widget/1.0.0/evil-widget-1.0.0.tgz": {npmTarball(t, "evil-widget", "1.0.0", "module.exports = 'widget'\n"), "denied", "MAL-2099-0002", "pkg:npm/evil-widget@1.0.0"},
		"sample/1.0/sample-1.0-py3-none-any.whl": {codeWheel(t, map[string]string{"sample/__init__.py": "VALUE = 1\n",
			"sample-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: sample\nVersion: 1.0\nSummary: cratectl SBOM generation fixture\n",
			"sample-1.0.dist-info/RECORD":   "sample/__init__.py,,\n"}), "allowed", "", "pkg:pypi/sample@1.0"},
		"notes/1.0/notes.txt": {[]byte("Release notes, not a package.\n"), "unassessed", "found no package", ""},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "deny_malicious": true, "generate_sboms": true, "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", policy)
	for path := range packages {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	syftRaw, _ := os.ReadFile(syft)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	if out := run(false, cli, agent...); !strings.Contains(out, "syft") {
		t.Fatal("the agent ran without the SBOM generator the policy needs", out)
	}
	if out := run(false, cli, append(agent, "--syft", syft, "--syft-sha256", strings.Repeat("0", 64))...); !strings.Contains(out, "syft-sha256") {
		t.Fatal("the agent ran a syft binary that does not match its digest", out)
	}
	out := run(true, cli, append(agent, "--syft", syft, "--syft-sha256", crypt.Digest(syftRaw))...)
	if !strings.Contains(out, "+ syft ") {
		t.Fatal("the agent's scanner does not name syft", out)
	}
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		if all := strings.Join(append(s.Reasons, s.Error), ";"); pkg.check != "" && !strings.Contains(all, pkg.check) {
			t.Fatal("evidence", path, all)
		}
		if !strings.Contains(s.Scanner, "+ syft ") {
			t.Fatal("the scan does not name the SBOM generator", path, s.Scanner)
		}
		// Withheld content withholds its SBOM too, so the allowed wheel's
		// generated document is read, and the denied package's finding names
		// the package the generated SBOM identified.
		code, document := call(reader, "GET", "/api/v1/repositories/pkgs/sbom?format=cyclonedx&document=1&path="+url.QueryEscape(path), nil)
		switch {
		case pkg.purl == "":
			if code == 200 {
				t.Fatal("a file without packages got an SBOM", path, document)
			}
			continue
		case pkg.want == "allowed":
			if code != 200 || !strings.Contains(document, pkg.purl) || !strings.Contains(document, `"name":"syft"`) {
				t.Fatal("the generated CycloneDX SBOM", path, code, document)
			}
			code, document = call(reader, "GET", "/api/v1/repositories/pkgs/sbom?format=spdx&document=1&path="+url.QueryEscape(path), nil)
			if code != 200 || !strings.Contains(document, pkg.purl) || !strings.Contains(document, "SPDXRef-DOCUMENT") || !strings.Contains(document, "Tool: syft") {
				t.Fatal("the generated SPDX SBOM", path, code, document)
			}
		default:
			found := false
			for _, finding := range s.Findings {
				found = found || finding.PURL == pkg.purl && finding.ID == pkg.check
			}
			if !found {
				t.Fatal("the denial does not name the generated SBOM's package", path, s.Findings)
			}
		}
		if served, _ := call(reader, "GET", "/r/pkgs/"+path, nil); (served == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, served)
		}
	}
}

// License policy over packages as their registries publish them. Stock curl
// fetches lodash 4.17.21 and @wordpress/hooks 5.4.1 from registry.npmjs.org
// and the requests 2.32.3 and chardet 5.2.0 wheels from pypi.org, each
// pinned by its SHA-256, into a review-required repository. The scan agent
// generates their SBOMs with stock syft, which records the licenses the
// packages' own metadata declares. A policy denying GPL-2.0-or-later and
// LGPL denies @wordpress/hooks and chardet, naming each license, while MIT
// lodash and Apache-2.0 requests are served with the registries' exact
// bytes. Lifting LGPL from the policy and re-evaluating serves chardet.
func TestLicensePolicyOverPublishedPackagesWithStockSyft(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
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
	p, done := newReplicationPair(t, "license-published-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "license-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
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
	calls := 0
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		calls++
		headers := []string{"Idempotency-Key", "license-published-" + strconv.Itoa(calls)}
		if !strings.HasPrefix(target, "/r/") && body != nil {
			headers = append(headers, "Content-Type", "application/json")
		}
		w := mavenHTTP(t, p.s, token, method, target, string(body), headers...)
		if w.Code != want {
			t.Fatal(method, target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}

	// The packages as their registries publish them.
	packages := []struct {
		path, url, sha256, license string
		denied                     bool
	}{
		{"npm/lodash-4.17.21.tgz", "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
			"6a087ac9e5702a0c9d60fbcd48696012646ec8df1491dea472b150e79fcaf804", "MIT", false},
		{"npm/hooks-5.4.1.tgz", "https://registry.npmjs.org/@wordpress/hooks/-/hooks-5.4.1.tgz",
			"abbcae7aec6c04fda7291ee8906a5fab649097f1f0fe3e59a440d6a1f3fb638e", "GPL-2.0-or-later", true},
		{"pypi/requests-2.32.3-py3-none-any.whl", "https://files.pythonhosted.org/packages/f9/9b/335f9764261e915ed497fcdeb11df5dfd6f7bf257d4a6a2a686d80da4d54/requests-2.32.3-py3-none-any.whl",
			"70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6", "Apache-2.0", false},
		{"pypi/chardet-5.2.0-py3-none-any.whl", "https://files.pythonhosted.org/packages/38/6f/f5fbc992a329ee4e0f288c1fe0e2ad9485ed064cac731ed2fe47dcc38cbf/chardet-5.2.0-py3-none-any.whl",
			"e1cf59446890a00105fe7b7912492ea04b6e6f06d4b742b2c788469e34c82970", "LGPL", true},
	}
	for n, pkg := range packages {
		file := filepath.Join(private, "package-"+strconv.Itoa(n))
		run(true, curl, "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "--max-time", "300", "--max-filesize", "16777216", "--output", file, pkg.url)
		raw, err := os.ReadFile(file)
		if err != nil || crypt.Digest(raw) != pkg.sha256 {
			t.Fatal("the registry served other bytes for", pkg.url, err)
		}
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+pkg.path, raw)
	}

	// Signed intelligence naming none of them: this journey is about
	// licenses.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archives := map[string]any{}
	for ecosystem, record := range map[string]string{
		"npm":  `{"schema_version":"1.6.0","id":"MAL-2099-0004","modified":"2026-12-01T00:00:00Z","summary":"an unrelated record","affected":[{"package":{"ecosystem":"npm","name":"cratectl-unrelated"},"versions":["1.0.0"]}]}`,
		"PyPI": `{"schema_version":"1.6.0","id":"MAL-2099-0005","modified":"2026-12-01T00:00:00Z","summary":"an unrelated record","affected":[{"package":{"ecosystem":"PyPI","name":"cratectl-unrelated"},"versions":["1.0"]}]}`,
	} {
		archive := osvArchive(t, record)
		expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/"+ecosystem+"/all.zip", archive)
		archives[ecosystem] = map[string]string{"path": "osv/v1/" + ecosystem + "/all.zip", "sha256": crypt.Digest(archive)}
	}
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": archives})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)

	policy := func(denied ...string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "generate_sboms": true, "denied_licenses": denied, "scanner_actors": []string{"scan-bot"}}})
		expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", body)
	}
	policy("GPL-2.0-or-later", "LGPL")
	for _, pkg := range packages {
		body, _ := json.Marshal(map[string]string{"path": pkg.path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	syftRaw, _ := os.ReadFile(syft)
	run(true, cli, "scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw),
		"--syft", syft, "--syft-sha256", crypt.Digest(syftRaw))

	decision := func(path string) store.Scan {
		t.Helper()
		var s store.Scan
		if raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil); json.Unmarshal([]byte(raw), &s) != nil {
			t.Fatal("scan", path, raw)
		}
		return s
	}
	served := func(path string) (int, string) {
		t.Helper()
		w := mavenHTTP(t, p.s, reader, "GET", "/r/pkgs/"+path, "")
		return w.Code, crypt.Digest(w.Body.Bytes())
	}
	for _, pkg := range packages {
		s := decision(pkg.path)
		reasons := strings.Join(s.Reasons, ";")
		if pkg.denied {
			if s.Decision != "denied" || !strings.Contains(reasons, "is licensed "+pkg.license+", which the policy denies") {
				t.Fatal("a package with a denied license", pkg.path, s.Decision, s.Status, s.Error, s.Reasons)
			}
			if code, _ := served(pkg.path); code != 403 {
				t.Fatal("served a package with a denied license", pkg.path, code)
			}
			continue
		}
		if s.Decision != "allowed" || strings.Contains(reasons, "licensed") {
			t.Fatal("a package with an accepted license", pkg.path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		if code, digest := served(pkg.path); code != 200 || digest != pkg.sha256 {
			t.Fatal("served", pkg.path, code, digest)
		}
		if document := expect(200, reader, "GET", "/api/v1/repositories/pkgs/sbom?format=cyclonedx&document=1&path="+url.QueryEscape(pkg.path), nil); !strings.Contains(document, `"`+pkg.license+`"`) {
			t.Fatal("the generated SBOM does not record the published license", pkg.path, pkg.license)
		}
	}

	// Lifting LGPL from the policy serves chardet once its scan is
	// evaluated again.
	policy("GPL-2.0-or-later")
	expect(200, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans/evaluate", nil)
	if s := decision(packages[3].path); s.Decision != "allowed" {
		t.Fatal("re-evaluation under the new policy", s.Decision, s.Reasons)
	}
	if code, digest := served(packages[3].path); code != 200 || digest != packages[3].sha256 {
		t.Fatal("served after the policy change", code, digest)
	}
	if s := decision(packages[1].path); s.Decision != "denied" {
		t.Fatal("the GPL denial did not survive re-evaluation", s.Decision)
	}
}
