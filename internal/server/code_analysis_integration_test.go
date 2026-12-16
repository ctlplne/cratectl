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
