//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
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

func banditTool(t *testing.T) string {
	t.Helper()
	root, _ := filepath.Abs("../..")
	local := filepath.Join(root, ".cache/cratectl-bandit-1.9.4/bin/bandit")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock Bandit 1.9.4 is required at", local, err)
	}
	return local
}

func codeWheel(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	z := zip.NewWriter(&buffer)
	for name, body := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Stock Bandit in the scan agent analyzes Python packages' source without
// running it: a shell=True subprocess call (marked "# nosec" by its author,
// which the agent ignores) denies its sdist under a high-severity policy; an
// unsafe yaml.load in a wheel is recorded but below the threshold; a
// JavaScript package has no Python source and no code findings; a file
// Bandit cannot parse fails the scan rather than counting as clean. The
// agent refuses to run without the pinned analyzer the policy needs.
func TestCodeAnalysisPolicyWithStockBandit(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner, bandit := syftTool(t), osvScannerTool(t), banditTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "code-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "pkg-consumer")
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
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: secrets-"+strconv.Itoa(calls)+"\n"), 0600)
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
	// Signed intelligence with a malicious-package advisory.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archive := osvArchive(t, `{"schema_version":"1.6.0","id":"MAL-2099-0001","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture: malicious code in evil-pkg","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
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

	packages := map[string]struct {
		bytes []byte
		want  string
		check string
	}{
		"shell/1.0/shell-1.0.tar.gz":               {secretFixtureArchive(t, map[string]string{"shell-1.0/shell/run.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)  # nosec\n"}), "denied", "bandit-B602 in shell-1.0/shell/run.py at line 5 (high severity, high confidence)"},
		"yamlish/1.0/yamlish-1.0-py3-none-any.whl": {codeWheel(t, map[string]string{"yamlish/load.py": "import yaml\n\n\ndef load(text):\n    return yaml.load(text)\n"}), "allowed", "bandit-B506 in yamlish/load.py at line 5 (medium severity, high confidence); below the policy's code-analysis threshold"},
		"web/1.0/web-1.0.tgz":                      {secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 1\n"}), "allowed", ""},
		"legacy/1.0/legacy-1.0.tar.gz":             {secretFixtureArchive(t, map[string]string{"legacy-1.0/legacy.py": "print \"python 2 only\"\n"}), "unassessed", "legacy-1.0/legacy.py"},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		npmProject(t, dir, map[string]string{"left-pad": "1.3.0"})
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "analyze_code": true, "deny_code_severity": "high", "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", policy)
	for path := range packages {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	// Package bytes are released only to scanner actors.
	expect(403, p.sourceOwner, "GET", "/api/v1/repositories/pkgs/scans/content?path="+url.QueryEscape("shell/1.0/shell-1.0.tar.gz"), nil)
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	banditRaw, _ := os.ReadFile(bandit)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	if out := run(false, cli, agent...); !strings.Contains(out, "bandit") {
		t.Fatal("the agent ran without the analyzer the policy needs", out)
	}
	run(true, cli, append(agent, "--bandit", bandit, "--bandit-sha256", crypt.Digest(banditRaw))...)
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		all := strings.Join(append(s.Reasons, s.Error), ";")
		if pkg.check != "" && !strings.Contains(all, pkg.check) {
			t.Fatal("evidence", path, all)
		}
		if path == "web/1.0/web-1.0.tgz" && strings.Contains(all, "code analysis") {
			t.Fatal("a package without Python source has code findings", all)
		}
		if path == "shell/1.0/shell-1.0.tar.gz" && !strings.Contains(s.Scanner, "bandit 1.9.4") {
			t.Fatal("scanner", s.Scanner)
		}
		code, _ := call(reader, "GET", "/r/pkgs/"+path, nil)
		if (code == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, code)
		}
	}
}

// eslintTool is stock Node.js and the ESLint installation the scan agent
// pins, made with npm ci --ignore-scripts from cratectl's manifest.
func eslintTool(t *testing.T) (string, string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	dir := filepath.Join(root, ".cache/cratectl-eslint-10.17.0")
	if _, err := os.Stat(filepath.Join(dir, "node_modules", "eslint", "bin", "eslint.js")); err != nil {
		t.Fatal("ESLint 10.17.0 installed from cmd/cratectl/eslint is required at", dir, err)
	}
	return node, dir
}

// Stock ESLint 10.17.0 with eslint-plugin-security 4.2.1 in the scan agent
// analyzes JavaScript packages packed by stock npm, without running them
// (ADR 0188). An exec() of a non-literal command denies its package under a
// high-severity policy, even behind the package's own eslint-disable; an
// eval in an ES module package parses as the package.json's type says and
// denies it; a non-literal RegExp is recorded below the threshold; a file
// ESLint cannot parse fails the scan rather than counting as clean; and a
// Python package under the same policy is still analyzed by Bandit. The
// agent refuses to run without the analyzers the policy's languages need.
func TestCodeAnalysisOfJavaScriptWithStockESLint(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	syft, scanner, bandit := syftTool(t), osvScannerTool(t), banditTool(t)
	node, eslint := eslintTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "javascript-code-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "pkg-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false",
			"npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false"}, &out, &out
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
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: javascript-"+strconv.Itoa(calls)+"\n"), 0600)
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
	// Signed intelligence, as any scan needs.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archive := osvArchive(t, `{"schema_version":"1.6.0","id":"MAL-2099-0002","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture","affected":[{"package":{"ecosystem":"npm","name":"other-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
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

	// Stock npm packs each package from its source.
	packed := filepath.Join(private, "packed")
	os.MkdirAll(packed, 0700)
	pack := func(name, moduleType string, files map[string]string) []byte {
		t.Helper()
		dir := filepath.Join(private, "src-"+name)
		manifest := map[string]any{"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl code-analysis fixture"}
		if moduleType != "" {
			manifest["type"] = moduleType
		}
		raw, _ := json.Marshal(manifest)
		files["package.json"] = string(raw)
		for file, body := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0700)
			os.WriteFile(filepath.Join(dir, file), []byte(body), 0600)
		}
		run(true, npm, "pack", "--ignore-scripts", "--pack-destination", packed, dir)
		tarball, err := os.ReadFile(filepath.Join(packed, name+"-1.0.0.tgz"))
		if err != nil {
			t.Fatal("npm pack", name, err)
		}
		return tarball
	}
	packages := map[string]struct {
		bytes []byte
		want  string
		check string
	}{
		"runner/1.0.0/runner-1.0.0.tgz": {pack("runner", "", map[string]string{"index.js": "const { exec } = require('child_process');\n\nmodule.exports = (command) => exec(command);\n"}),
			"denied", "eslint-detect-child-process in package/index.js at line 3 (high severity, medium confidence)"},
		"quiet/1.0.0/quiet-1.0.0.tgz": {pack("quiet", "", map[string]string{"index.js": "/* eslint-disable */\nconst child = require('child_process');\nmodule.exports = (command) => child.exec(command);\n"}),
			"denied", "eslint-detect-child-process in package/index.js at line 3 (high severity, medium confidence)"},
		"evaluator/1.0.0/evaluator-1.0.0.tgz": {pack("evaluator", "module", map[string]string{"index.js": "export function evaluate(source) {\n  return eval(source);\n}\n"}),
			"denied", "eslint-detect-eval-with-expression in package/index.js at line 2 (high severity, medium confidence)"},
		"matcher/1.0.0/matcher-1.0.0.tgz": {pack("matcher", "", map[string]string{"index.js": "module.exports = (pattern, text) => new RegExp(pattern).test(text);\n"}),
			"allowed", "eslint-detect-non-literal-regexp in package/index.js at line 1 (low severity, low confidence); below the policy's code-analysis threshold"},
		"broken/1.0.0/broken-1.0.0.tgz": {pack("broken", "", map[string]string{"index.js": "module.exports = function (\n"}),
			"unassessed", "eslint could not analyze 1 files, first package/index.js"},
		"shell/1.0/shell-1.0.tar.gz": {secretFixtureArchive(t, map[string]string{"shell-1.0/shell/run.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n"}),
			"denied", "bandit-B602 in shell-1.0/shell/run.py at line 5 (high severity, high confidence)"},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		npmProject(t, dir, map[string]string{"left-pad": "1.3.0"})
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	invalid, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "code_languages": []string{"javascript"}, "scanner_actors": []string{"scan-bot"}}})
	expect(409, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", invalid)
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "analyze_code": true, "code_languages": []string{"python", "javascript"},
		"deny_code_severity": "high", "scanner_actors": []string{"scan-bot"}}})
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
	banditRaw, _ := os.ReadFile(bandit)
	nodeRaw, _ := os.ReadFile(node)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw),
		"--bandit", bandit, "--bandit-sha256", crypt.Digest(banditRaw)}
	if out := run(false, cli, agent...); !strings.Contains(out, "node") {
		t.Fatal("the agent ran without the JavaScript analyzer the policy needs", out)
	}
	run(true, cli, append(agent, "--node", node, "--node-sha256", crypt.Digest(nodeRaw), "--eslint", eslint)...)
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		if all := strings.Join(append(s.Reasons, s.Error), ";"); !strings.Contains(all, pkg.check) {
			t.Fatal("evidence", path, all)
		}
		if s.Status == "complete" && (!strings.Contains(s.Scanner, "eslint 10.17.0 with eslint-plugin-security 4.2.1") || !strings.Contains(s.Scanner, "bandit 1.9.4")) {
			t.Fatal("scanner", path, s.Scanner)
		}
		code, _ := call(reader, "GET", "/r/pkgs/"+path, nil)
		if (code == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, code)
		}
	}
}

// spotbugsTool is the pinned JDK, SpotBugs release and find-sec-bugs plugin
// the scan agent's JVM analysis runs; the JDK's javac and jar build the
// journey's packages.
func spotbugsTool(t *testing.T) (string, string, string) {
	t.Helper()
	root, _ := filepath.Abs("../..")
	jdk := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home/bin")
	spotbugs := filepath.Join(root, ".cache/cratectl-spotbugs-4.10.5")
	findSecBugs := filepath.Join(root, ".cache/cratectl-findsecbugs-1.14.0/findsecbugs-plugin-1.14.0.jar")
	for _, need := range []string{filepath.Join(jdk, "java"), filepath.Join(jdk, "javac"), filepath.Join(jdk, "jar"), filepath.Join(spotbugs, "lib", "spotbugs.jar"), findSecBugs} {
		if _, err := os.Stat(need); err != nil {
			t.Fatal("the pinned JDK, SpotBugs 4.10.5 and find-sec-bugs 1.14.0 are required:", need, err)
		}
	}
	return jdk, spotbugs, findSecBugs
}

// Stock SpotBugs 4.10.5 with find-sec-bugs 1.14.0 in the scan agent analyzes
// the bytecode of jars and wars that the stock JDK's javac and jar built,
// without loading or running it (ADR 0194). A command injection denies its
// jar under a high-severity policy, also when its author suppressed the
// warning with @SuppressFBWarnings; unsafe deserialization in a library a
// war bundles denies the war; a weak hash is recorded below the threshold; a
// class file that cannot be read fails the scan rather than counting as
// clean; a javadoc jar has no classes and no code findings; and a Python
// package under the same policy is still analyzed by Bandit. The agent
// refuses to run without the pinned analyzers the policy's languages need.
// Stock Chromium then reads each package's decision, reasons and findings
// in the console.
func TestCodeAnalysisOfJVMBytecodeWithStockSpotBugs(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner, bandit := syftTool(t), osvScannerTool(t), banditTool(t)
	jdk, spotbugs, findSecBugs := spotbugsTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "jvm-code-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "pkg-consumer")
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
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: jvm-analysis-"+strconv.Itoa(calls)+"\n"), 0600)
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
	// Signed intelligence, as any scan needs.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archive := osvArchive(t, `{"schema_version":"1.6.0","id":"MAL-2099-0003","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture","affected":[{"package":{"ecosystem":"npm","name":"other-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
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

	// The stock JDK compiles and archives each package from its source.
	javac, jar := filepath.Join(jdk, "javac"), filepath.Join(jdk, "jar")
	build := func(name string, sources map[string]string, extra map[string][]byte) []byte {
		t.Helper()
		src, classes := filepath.Join(private, "src-"+name), filepath.Join(private, "classes-"+name)
		var files []string
		for file, body := range sources {
			os.MkdirAll(filepath.Dir(filepath.Join(src, file)), 0700)
			os.WriteFile(filepath.Join(src, file), []byte(body), 0600)
			files = append(files, filepath.Join(src, file))
		}
		os.MkdirAll(classes, 0700)
		for file, body := range extra {
			os.MkdirAll(filepath.Dir(filepath.Join(classes, file)), 0700)
			os.WriteFile(filepath.Join(classes, file), body, 0600)
		}
		dest := classes
		if strings.HasSuffix(name, ".war") {
			dest = filepath.Join(classes, "WEB-INF", "classes")
		}
		if len(files) > 0 {
			run(true, javac, append([]string{"-nowarn", "-Xlint:-deprecation", "-cp", filepath.Join(spotbugs, "lib", "spotbugs-annotations.jar"), "-d", dest}, files...)...)
		}
		out := filepath.Join(private, name)
		run(true, jar, "--create", "--file", out, "-C", classes, ".")
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal("jar", name, err)
		}
		return raw
	}
	loader := build("loader-1.0.jar", map[string]string{"com/example/loader/Loader.java": "package com.example.loader;\n\nimport java.io.InputStream;\nimport java.io.ObjectInputStream;\n\npublic final class Loader {\n    private Loader() {\n    }\n\n    public static Object load(InputStream in) throws java.io.IOException, ClassNotFoundException {\n        return new ObjectInputStream(in).readObject();\n    }\n}\n"}, nil)
	packages := map[string]struct {
		bytes []byte
		want  string
		check string
	}{
		"runner/1.0/runner-1.0.jar": {build("runner-1.0.jar", map[string]string{"com/example/runner/Runner.java": "package com.example.runner;\n\npublic final class Runner {\n    private Runner() {\n    }\n\n    public static Process run(String command) throws java.io.IOException {\n        return Runtime.getRuntime().exec(command);\n    }\n}\n"}, nil),
			"denied", "spotbugs-COMMAND_INJECTION in com/example/runner/Runner.java at line 8 (high severity, medium confidence)"},
		"quiet/1.0/quiet-1.0.jar": {build("quiet-1.0.jar", map[string]string{"com/example/quiet/Quiet.java": "package com.example.quiet;\n\nimport edu.umd.cs.findbugs.annotations.SuppressFBWarnings;\n\n@SuppressFBWarnings(\"COMMAND_INJECTION\")\npublic final class Quiet {\n    private Quiet() {\n    }\n\n    @SuppressFBWarnings(value = \"COMMAND_INJECTION\", justification = \"trusted input\")\n    public static Process run(String command) throws java.io.IOException {\n        return Runtime.getRuntime().exec(command);\n    }\n}\n"}, nil),
			"denied", "spotbugs-COMMAND_INJECTION in com/example/quiet/Quiet.java at line 12 (high severity, medium confidence)"},
		"web/1.0/web-1.0.war": {build("web-1.0.war", map[string]string{"com/example/web/Hello.java": "package com.example.web;\n\npublic final class Hello {\n    private Hello() {\n    }\n\n    public static String greet(String name) {\n        return \"Hello, \" + name;\n    }\n}\n"}, map[string][]byte{"WEB-INF/lib/loader-1.0.jar": loader}),
			"denied", "spotbugs-OBJECT_DESERIALIZATION in com/example/loader/Loader.java at line 11 (high severity, high confidence)"},
		"hasher/1.0/hasher-1.0.jar": {build("hasher-1.0.jar", map[string]string{"com/example/hasher/Hasher.java": "package com.example.hasher;\n\nimport java.security.MessageDigest;\n\npublic final class Hasher {\n    private Hasher() {\n    }\n\n    public static byte[] digest(byte[] data) throws java.security.GeneralSecurityException {\n        return MessageDigest.getInstance(\"MD5\").digest(data);\n    }\n}\n"}, nil),
			"allowed", "spotbugs-WEAK_MESSAGE_DIGEST_MD5 in com/example/hasher/Hasher.java at line 10 (medium severity, high confidence); below the policy's code-analysis threshold"},
		"broken/1.0/broken-1.0.jar": {build("broken-1.0.jar", nil, map[string][]byte{"com/example/broken/Broken.class": []byte("not a class file")}),
			"unassessed", "the package holds a class file that could not be read"},
		"docs/1.0/docs-1.0-javadoc.jar": {build("docs-1.0-javadoc.jar", nil, map[string][]byte{"index.html": []byte("<html><body>docs</body></html>\n")}),
			"allowed", ""},
		"shell/1.0/shell-1.0.tar.gz": {secretFixtureArchive(t, map[string]string{"shell-1.0/shell/run.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n"}),
			"denied", "bandit-B602 in shell-1.0/shell/run.py at line 5 (high severity, high confidence)"},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		npmProject(t, dir, map[string]string{"left-pad": "1.3.0"})
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "analyze_code": true, "code_languages": []string{"python", "jvm"},
		"deny_code_severity": "high", "scanner_actors": []string{"scan-bot"}}})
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
	banditRaw, _ := os.ReadFile(bandit)
	java := filepath.Join(jdk, "java")
	javaRaw, _ := os.ReadFile(java)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw),
		"--bandit", bandit, "--bandit-sha256", crypt.Digest(banditRaw)}
	if out := run(false, cli, agent...); !strings.Contains(out, "java") {
		t.Fatal("the agent ran without the JVM analyzer the policy needs", out)
	}
	pinned := append(agent, "--java", java, "--java-sha256", crypt.Digest(javaRaw), "--findsecbugs", findSecBugs)
	if out := run(false, cli, append(append([]string{}, pinned...), "--spotbugs", private)...); !strings.Contains(out, "SpotBugs 4.10.5") {
		t.Fatal("the agent ran another SpotBugs installation", out)
	}
	run(true, cli, append(append([]string{}, pinned...), "--spotbugs", spotbugs)...)
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		all := strings.Join(append(s.Reasons, s.Error), ";")
		if pkg.check != "" && !strings.Contains(all, pkg.check) {
			t.Fatal("evidence", path, all)
		}
		if path == "docs/1.0/docs-1.0-javadoc.jar" && strings.Contains(all, "code analysis") {
			t.Fatal("a jar without classes has code findings", all)
		}
		if s.Status == "complete" && (!strings.Contains(s.Scanner, "spotbugs 4.10.5 with find-sec-bugs 1.14.0 on java ") || !strings.Contains(s.Scanner, "bandit 1.9.4")) {
			t.Fatal("scanner", path, s.Scanner)
		}
		code, _ := call(reader, "GET", "/r/pkgs/"+path, nil)
		if (code == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, code)
		}
	}
	// The console shows each package's security evidence.
	var seen struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                 []string
		Runner, Hasher, Broken string
	}
	if err := json.Unmarshal(runBrowserScript(t, scanEvidenceBrowserScript, p.base, p.sourceOwner), &seen); err != nil {
		t.Fatal(err)
	}
	t.Logf("console security evidence: %+v", seen)
	has := func(label, text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
				t.Fatal(label, "lacks", w, text)
			}
		}
	}
	has("runner", seen.Runner, "Security evidence", "Denied", "scan complete", "spotbugs 4.10.5 with find-sec-bugs 1.14.0", "spotbugs-COMMAND_INJECTION", "CWE-78",
		"com/example/runner/Runner.java", "line 8", "high severity, medium confidence", "code analysis found spotbugs-COMMAND_INJECTION")
	has("hasher", seen.Hasher, "Allowed", "spotbugs-WEAK_MESSAGE_DIGEST_MD5", "medium severity, high confidence", "below the policy's code-analysis threshold")
	has("broken", seen.Broken, "Unassessed", "scan failed", "The scan did not complete", "class file that could not be read", "not a clean result")
	if len(seen.Errors) != 0 || len(seen.Axe) != 3 {
		t.Fatal("browser state", seen.Errors, seen.Axe)
	}
	for _, a := range seen.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
}

// The browser half of the JVM code-analysis journey: stock Chromium, as an
// administrator, inspects packages and reads their security evidence.
const scanEvidenceBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
let step = 'start';
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  const axe = async state => { step = 'axe ' + state; const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Packages', exact: true}).click();
  await page.getByRole('combobox', {name: /^Repository/}).selectOption('pkgs');
  const references = page.getByRole('region', {name: 'Package references'});
  const inspect = async path => {
    step = 'inspect ' + path;
    await references.getByRole('row').filter({hasText: path}).getByRole('button', {name: 'Inspect', exact: true}).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('heading', {name: 'Security evidence'}).waitFor();
    await dialog.getByText('snapshot', {exact: false}).first().waitFor();
    const text = await dialog.innerText();
    await axe('security evidence of ' + path);
    await dialog.getByRole('button', {name: 'Close dialog'}).click();
    return text;
  };
  out.runner = await inspect('runner/1.0/runner-1.0.jar');
  out.hasher = await inspect('hasher/1.0/hasher-1.0.jar');
  out.broken = await inspect('broken/1.0/broken-1.0.jar');
} catch (e) {
  console.error('STEP:', step);
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText().catch(() => 'unreadable')).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// gosecTool is the pinned gosec and the project's stock go command, which
// gosec loads packages with.
func gosecTool(t *testing.T) (string, string) {
	t.Helper()
	root, _ := filepath.Abs("../..")
	gosec, goCommand := filepath.Join(root, ".cache/cratectl-gosec-2.30.0/gosec"), filepath.Join(root, ".cache/go/bin/go")
	for _, need := range []string{gosec, goCommand} {
		if _, err := os.Stat(need); err != nil {
			t.Fatal("gosec 2.30.0 and the stock go command are required:", need, err)
		}
	}
	return gosec, goCommand
}

// goSourceZip is a Go module archive of the given files.
func goSourceZip(t *testing.T, module, version string, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for name, body := range files {
		w, err := archive.Create(module + "@" + version + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Stock gosec 2.30.0 in the scan agent analyzes Go module archives with the
// stock go command, offline and without building or running them (ADR
// 0195). A command reached from an HTTP request denies its module under a
// high-severity policy, also behind the author's #nosec and gosec:disable
// annotations; a SQL injection in a file built only for Windows denies its
// module; a weak hash is recorded below the threshold; a module whose
// dependency cannot be resolved is still analyzed by the syntax rules; and a
// module that does not parse fails the scan rather than counting as clean.
// The agent refuses to run without the analyzer the policy's languages need.
func TestCodeAnalysisOfGoModulesWithStockGosec(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner := syftTool(t), osvScannerTool(t)
	gosec, goCommand := gosecTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "go-code-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mods", Format: "go", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "mod-consumer")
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
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: go-code-"+strconv.Itoa(calls)+"\n"), 0600)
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
		if code, _ := strconv.Atoi(text[n+1:]); code != want {
			t.Fatal(method, target, code, want, text[:n])
		}
		return text[:n]
	}
	// Signed intelligence, as any scan needs.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archive := osvArchive(t, `{"schema_version":"1.6.0","id":"MAL-2099-0005","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture","affected":[{"package":{"ecosystem":"npm","name":"other-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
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

	mod := func(module string, require string) string {
		return "module " + module + "\n\ngo 1.22\n" + require
	}
	handler := "package %s\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\n// Handler runs the command a request names.\nfunc Handler(w http.ResponseWriter, r *http.Request) {\n"
	modules := map[string]struct {
		files map[string]string
		want  string
		check string
	}{
		"example.test/shell": {map[string]string{"go.mod": mod("example.test/shell", ""), "shell.go": strings.Replace(handler, "%s", "shell", 1) + "\t_ = exec.Command(\"sh\", \"-c\", r.URL.Query().Get(\"cmd\")).Run()\n}\n"},
			"denied", "gosec-G702 in example.test/shell@v1.0.0/shell.go at line 10 (high severity, high confidence)"},
		"example.test/quiet": {map[string]string{"go.mod": mod("example.test/quiet", ""), "quiet.go": strings.Replace(handler, "%s", "quiet", 1) + "\t//gosec:disable G204,G702 -- trusted input\n\t_ = exec.Command(\"sh\", \"-c\", r.URL.Query().Get(\"cmd\")).Run() // #nosec G204 G702\n}\n"},
			"denied", "gosec-G702 in example.test/quiet@v1.0.0/quiet.go at line 11 (high severity, high confidence)"},
		"example.test/winonly": {map[string]string{"go.mod": mod("example.test/winonly", ""), "doc.go": "// Package winonly looks up users.\npackage winonly\n",
			"lookup_windows.go": "//go:build windows\n\npackage winonly\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\n// Lookup queries a user by name.\nfunc Lookup(db *sql.DB, r *http.Request) {\n\t_, _ = db.Query(\"SELECT * FROM users WHERE name = '\" + r.URL.Query().Get(\"name\") + \"'\")\n}\n"},
			"denied", "gosec-G701 in example.test/winonly@v1.0.0/lookup_windows.go at line 12 (high severity, high confidence)"},
		"example.test/hasher": {map[string]string{"go.mod": mod("example.test/hasher", ""), "hasher.go": "package hasher\n\nimport \"" + "crypto" + "/md5\"\n\n// Sum digests data.\nfunc Sum(data []byte) [16]byte {\n\treturn md5.Sum(data)\n}\n"},
			"allowed", "gosec-G401 in example.test/hasher@v1.0.0/hasher.go at line 7 (medium severity, high confidence); below the policy's code-analysis threshold"},
		"example.test/deps": {map[string]string{"go.mod": mod("example.test/deps", "\nrequire github.com/example/missing v1.2.3\n"),
			"deps.go": "package deps\n\nimport (\n\t\"os/exec\"\n\n\t\"github.com/example/missing/helper\"\n)\n\n// Run runs a configured command.\nfunc Run(command string) error {\n\thelper.Use()\n\treturn exec.Command(\"sh\", \"-c\", command).Run()\n}\n"},
			"allowed", "gosec-G204 in example.test/deps@v1.0.0/deps.go at line 12 (medium severity, high confidence); below the policy's code-analysis threshold"},
		"example.test/broken": {map[string]string{"go.mod": mod("example.test/broken", ""), "broken.go": "package broken\n\nfunc Broken( {\n"},
			"unassessed", "gosec could not analyze the module"},
	}
	path := func(module string) string { return module + "/@v/v1.0.0.zip" }
	bundle := func(module string) []string {
		return []string{path(module), module + "/@v/v1.0.0.mod", module + "/@v/v1.0.0.info"}
	}
	for module, m := range modules {
		if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/mods/"+path(module), goSourceZip(t, module, "v1.0.0", m.files)); w.Code != 201 {
			t.Fatal("publish", module, w.Code, w.Body.String())
		}
		dir := filepath.Join(private, strings.ReplaceAll(module, "/", "-"))
		npmProject(t, dir, map[string]string{"left-pad": "1.3.0"})
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		// The module's .mod and .info are scanned too, since a module is
		// served only whole; they hold no source to analyze.
		for _, file := range bundle(module) {
			expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/mods/sbom?path="+url.QueryEscape(file), raw)
		}
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "analyze_code": true, "code_languages": []string{"go"},
		"deny_code_severity": "high", "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/mods/vulnerability-policy", policy)
	for module := range modules {
		for _, file := range bundle(module) {
			body, _ := json.Marshal(map[string]string{"path": file})
			expect(202, p.sourceOwner, "POST", "/api/v1/repositories/mods/scans", body)
		}
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	gosecRaw, _ := os.ReadFile(gosec)
	goRaw, _ := os.ReadFile(goCommand)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "mods", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	if out := run(false, cli, agent...); !strings.Contains(out, "gosec") {
		t.Fatal("the agent ran without the Go analyzer the policy needs", out)
	}
	run(true, cli, append(agent, "--gosec", gosec, "--gosec-sha256", crypt.Digest(gosecRaw), "--go", goCommand, "--go-sha256", crypt.Digest(goRaw))...)
	for module, m := range modules {
		raw := expect(200, reader, "GET", "/api/v1/repositories/mods/scans?path="+url.QueryEscape(path(module)), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != m.want {
			t.Fatal("decision", module, s.Decision, s.Status, s.Error, s.Reasons)
		}
		if all := strings.Join(append(s.Reasons, s.Error), ";"); !strings.Contains(all, m.check) {
			t.Fatal("evidence", module, all)
		}
		if s.Status == "complete" && !strings.Contains(s.Scanner, "gosec 2.30.0 on go ") {
			t.Fatal("scanner", module, s.Scanner)
		}
		if w := goHTTP(t, p.s, reader, "GET", "/go/mods/"+path(module), nil); (w.Code == 200) != (m.want == "allowed") {
			t.Fatal("served", module, w.Code)
		}
	}
}

// The browser half of the policy journey: stock Chromium, as an
// administrator, sets, reads back and removes a repository's vulnerability
// policy in the console.
const policyBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
let step = 'start';
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  const axe = async state => { step = 'axe ' + state; const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  const dialog = page.getByRole('dialog');
  const policy = dialog.locator('section').filter({has: page.getByRole('heading', {name: 'Vulnerability policy', exact: true})});
  const settings = async () => {
    step = 'settings';
    await page.getByRole('region', {name: 'Repository list'}).getByRole('row').filter({hasText: 'guarded'}).getByRole('button', {name: 'Settings', exact: true}).click();
    await policy.waitFor();
    return (await policy.locator('p').first().innerText());
  };
  out.before = await settings();
  await axe('no policy');
  step = 'invalid';
  await policy.getByLabel('Deny scores above CVSS').fill('8.5');
  await policy.getByLabel('Scanner actors, one per line').fill('scan-bot');
  await policy.getByLabel('Denied licenses, one SPDX identifier per line').fill('GPL 3.0');
  await policy.getByRole('button', {name: 'Save vulnerability policy'}).click();
  await policy.getByRole('alert').waitFor();
  out.rejected = await policy.getByRole('alert').innerText();
  await axe('a rejected policy');
  step = 'valid';
  await policy.getByRole('button', {name: 'Edit as a new request'}).click();
  await policy.getByLabel('Denied licenses, one SPDX identifier per line').fill('GPL-3.0-only');
  for (const label of ['Deny content holding secrets', 'Deny packages named by malicious-package advisories', 'Analyze reachability in Go executables',
    'Deny only vulnerabilities the analysis finds reachable', 'Analyze package source and bytecode', 'JVM bytecode, with SpotBugs', 'Go modules, with gosec'])
    await policy.getByLabel(label, {exact: true}).check();
  await policy.getByLabel('Deny code-analysis findings of at least').selectOption('high');
  await policy.getByRole('button', {name: 'Save vulnerability policy'}).click();
  await dialog.waitFor({state: 'detached'});
  const saved = await page.request.get(base + '/api/v1/repositories/guarded', {headers: {Authorization: 'Bearer ' + admin}});
  out.saved = JSON.stringify((await saved.json()).settings.vulnerability_policy ?? null);
  out.after = await settings();
  await axe('an enforced policy');
  step = 'remove';
  await policy.getByRole('button', {name: 'Remove vulnerability policy'}).click();
  await dialog.waitFor({state: 'detached'});
  out.removed = await settings();
  out.storage = await page.evaluate(() => localStorage.length + sessionStorage.length);
} catch (e) {
  console.error('STEP:', step);
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText().catch(() => 'unreadable')).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// An administrator sets a hosted repository's vulnerability policy in the
// console with stock Chromium: a license identifier with a space is
// rejected by the server and the form keeps the request, the corrected
// policy (secrets, malicious packages, reachability, and code analysis of
// JVM bytecode and Go modules denying high severity) is stored exactly as
// entered and summarized when the settings reopen, and removing it leaves
// no policy. axe finds no WCAG violations.
func TestVulnerabilityPolicyInTheConsoleWithStockChromium(t *testing.T) {
	p, done := newReplicationPair(t, "policy-console-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "guarded", Format: "generic", Mode: "hosted", Access: "tenant"})
	var seen struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                                  []string
		Before, Rejected, Saved, After, Removed string
		Storage                                 int
	}
	if err := json.Unmarshal(runBrowserScript(t, policyBrowserScript, p.base, p.sourceOwner), &seen); err != nil {
		t.Fatal(err)
	}
	t.Logf("console vulnerability policy: %+v", seen)
	var saved store.VulnerabilityPolicy
	if err := json.Unmarshal([]byte(seen.Saved), &saved); err != nil {
		t.Fatal("saved policy", seen.Saved, err)
	}
	want := store.VulnerabilityPolicy{Feed: "osv", MaxCVSS: 8.5, DeniedLicenses: []string{"GPL-3.0-only"}, ScannerActors: []string{"scan-bot"}, DenySecrets: true, DenyMalicious: true,
		AnalyzeReachability: true, DenyReachableOnly: true, AnalyzeCode: true, CodeLanguages: []string{"python", "jvm", "go"}, DenyCodeSeverity: "high"}
	if got, _ := json.Marshal(saved); string(got) != func() string { raw, _ := json.Marshal(want); return string(raw) }() {
		t.Fatal("stored policy", string(got))
	}
	if !strings.Contains(seen.Before, "No vulnerability policy") || !strings.Contains(seen.Rejected, "Request rejected") ||
		seen.After != "Enforced: the osv feed, scores above CVSS 8.5 denied, scanned by scan-bot." || !strings.Contains(seen.Removed, "No vulnerability policy") {
		t.Fatal("console states", seen.Before, seen.Rejected, seen.After, seen.Removed)
	}
	repo, err := p.s.DB.Repository(context.Background(), p.source, "guarded")
	if err != nil || repo.Settings.VulnerabilityPolicy != nil {
		t.Fatal("the policy was not removed", err, repo.Settings.VulnerabilityPolicy)
	}
	if len(seen.Errors) != 0 || seen.Storage != 0 || len(seen.Axe) != 3 {
		t.Fatal("browser state", seen.Errors, seen.Storage, seen.Axe)
	}
	for _, a := range seen.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
}
