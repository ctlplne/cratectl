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
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: jvm-"+strconv.Itoa(calls)+"\n"), 0600)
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
}
