//go:build linux && sandbox_tools

// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The agent's stock analyzers run under the sandbox: syft generates SBOMs
// for an npm tarball, osv-scanner finds the advisory that names it in an
// offline database, gitleaks finds a credential planted in it, and ESLint on
// Node.js finds its non-literal exec(). Run with -tags sandbox_tools and
// CRATECTL_SANDBOX_TOOLS naming a directory of Linux builds of syft,
// osv-scanner, gitleaks and node, and an eslint directory installed from
// cmd/cratectl/eslint.
func TestScannerSandboxRunsStockAnalyzers(t *testing.T) {
	tools := os.Getenv("CRATECTL_SANDBOX_TOOLS")
	if tools == "" {
		t.Fatal("CRATECTL_SANDBOX_TOOLS must name the analyzers' directory")
	}
	abi := landlockABI()
	if abi < 1 {
		t.Fatal("this kernel offers no Landlock")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentSandbox = &sandboxPolicy{self: self, abi: abi}
	defer func() { agentSandbox = nil }()
	ctx := context.Background()
	dir := t.TempDir()

	random := rand.New(rand.NewSource(time.Now().UnixNano()))
	letters := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	token := "ghp_"
	for range 36 {
		token += string(letters[random.Intn(len(letters))])
	}
	var tarball bytes.Buffer
	gz := gzip.NewWriter(&tarball)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"package/package.json": `{"name":"evil-widget","version":"1.0.0","license":"MIT"}`,
		"package/config.js":    "module.exports = { token: '" + token + "' }\n",
		"package/run.js":       "const { exec } = require('child_process');\nmodule.exports = (command) => exec(command);\n",
	} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	content := tarball.Bytes()

	cdx, spdx, message := generateSBOM(ctx, filepath.Join(tools, "syft"), dir, "widget/evil-widget-1.0.0.tgz", crypt.Digest(content), content)
	if message != "" || !bytes.Contains(cdx, []byte("pkg:npm/evil-widget@1.0.0")) || !bytes.Contains(spdx, []byte("SPDXRef-DOCUMENT")) {
		t.Fatal("sandboxed syft", message, string(cdx))
	}

	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, _ := z.Create("MAL-2099-0004.json")
	w.Write([]byte(`{"schema_version":"1.6.0","id":"MAL-2099-0004","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture","affected":[{"package":{"ecosystem":"npm","name":"evil-widget"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`))
	z.Close()
	db := filepath.Join(dir, "db", "osv-scalibr", "npm")
	if os.MkdirAll(db, 0700) != nil || os.WriteFile(filepath.Join(db, "all.zip"), archive.Bytes(), 0600) != nil {
		t.Fatal("stage the database")
	}
	findings, status, message := scanSBOM(ctx, filepath.Join(tools, "osv-scanner"), dir, "cyclonedx", cdx)
	if status != "complete" || len(findings) != 1 || findings[0].ID != "MAL-2099-0004" {
		t.Fatal("sandboxed osv-scanner", status, message, findings)
	}

	secrets, status, message := scanSecrets(ctx, filepath.Join(tools, "gitleaks"), dir, "widget/evil-widget-1.0.0.tgz", content)
	if status != "complete" || len(secrets) == 0 || !strings.HasPrefix(secrets[0].ID, "SECRET:") {
		t.Fatal("sandboxed gitleaks", status, message, secrets)
	}
	code, analyzed, err := analyzeJavaScript(ctx, filepath.Join(tools, "node"), filepath.Join(tools, "eslint"), dir, "widget/evil-widget-1.0.0.tgz", content)
	if err != nil || !analyzed || len(code) != 1 || code[0].ID != "CODE:eslint-detect-child-process" || code[0].Package != "package/run.js" {
		t.Fatal("sandboxed eslint", analyzed, err, code)
	}
	t.Logf("Landlock ABI %d: syft, osv-scanner, gitleaks and eslint ran confined; %d secret finding(s)", abi, len(secrets))
}
