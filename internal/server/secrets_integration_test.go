//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"math/rand"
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

func gitleaksTool(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-gitleaks-8.30.1/gitleaks")
	if _, err := os.Stat(local); err == nil {
		return local
	}
	if found, err := exec.LookPath("gitleaks"); err == nil {
		return found
	}
	t.Fatal("stock gitleaks is required; integration never silently skips")
	return ""
}

func secretFixtureArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("archive")
	}
	return buffer.Bytes()
}

// The scan agent's pinned gitleaks finds a test credential inside a
// package's nested archive and the policy denies it without ever recording
// the secret; a malicious-package advisory denies a package whatever its
// score; clean content is allowed. The agent refuses to run without the
// pinned secret scanner the policy needs.
func TestSecretAndMaliciousPackagePolicyWithStockScanners(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner, gitleaks := syftTool(t), osvScannerTool(t), gitleaksTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "secrets-other")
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

	// A test credential generated now; it grants nothing anywhere.
	random := rand.New(rand.NewSource(time.Now().UnixNano()))
	letters := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	token := "ghp_"
	for range 36 {
		token += string(letters[random.Intn(len(letters))])
	}
	packages := map[string]struct {
		bytes []byte
		deps  map[string]string
		want  string
	}{
		"clean/1.0/clean.tgz": {secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 1\n"}), map[string]string{"left-pad": "1.3.0"}, "allowed"},
		"leaky/1.0/leaky.tgz": {secretFixtureArchive(t, map[string]string{"package/lib/config.js": "const token = \"" + token + "\";\n"}), map[string]string{"left-pad": "1.3.0"}, "denied"},
		"evil/1.0/evil.tgz":   {secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 2\n"}), map[string]string{"evil-pkg": "1.0.0"}, "denied"},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		npmProject(t, dir, pkg.deps)
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "deny_secrets": true, "deny_malicious": true, "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", policy)
	for path := range packages {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	// Package bytes are released only to scanner actors.
	expect(403, p.sourceOwner, "GET", "/api/v1/repositories/pkgs/scans/content?path="+url.QueryEscape("leaky/1.0/leaky.tgz"), nil)
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	gitleaksRaw, _ := os.ReadFile(gitleaks)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	run(false, cli, agent...)
	out := run(true, cli, append(agent, "--gitleaks", gitleaks, "--gitleaks-sha256", crypt.Digest(gitleaksRaw))...)
	if strings.Contains(out, token) {
		t.Fatal("the agent printed the secret")
	}
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want || strings.Contains(raw, token[4:]) {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		reasons := strings.Join(s.Reasons, ";")
		switch path {
		case "leaky/1.0/leaky.tgz":
			if !strings.Contains(reasons, "github-pat") || !strings.Contains(reasons, "package/lib/config.js") {
				t.Fatal("secret reason", reasons)
			}
		case "evil/1.0/evil.tgz":
			if !strings.Contains(reasons, "MAL-2099-0001") {
				t.Fatal("malicious reason", reasons)
			}
		}
		code, _ := call(reader, "GET", "/r/pkgs/"+path, nil)
		if (code == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, code)
		}
	}
}
