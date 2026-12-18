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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The agent's stock analyzers run under the sandbox: syft generates SBOMs
// for an npm tarball, osv-scanner finds the advisory that names it in an
// offline database, gitleaks finds a credential planted in it, ESLint on
// Node.js finds its non-literal exec(), SpotBugs with find-sec-bugs on the
// JVM finds a command injection in a jar's bytecode, and gosec with the go
// command finds one in a Go module. Run with -tags sandbox_tools and
// CRATECTL_SANDBOX_TOOLS naming a directory of Linux builds of syft,
// osv-scanner, gitleaks, node and gosec, an eslint directory installed from
// cmd/cratectl/eslint, a Linux JDK in jdk, a Go toolchain in go, the
// SpotBugs 4.10.5 release in spotbugs and the find-sec-bugs 1.14.0 jar as
// findsecbugs.jar.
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
	jdk, src, classes, jar := filepath.Join(tools, "jdk", "bin"), filepath.Join(dir, "jvm-src"), filepath.Join(dir, "jvm-classes"), filepath.Join(dir, "runner-1.0.jar")
	os.MkdirAll(filepath.Join(src, "com", "example"), 0700)
	os.WriteFile(filepath.Join(src, "com", "example", "Runner.java"), []byte("package com.example;\n\npublic final class Runner {\n    public static Process run(String command) throws java.io.IOException {\n        return Runtime.getRuntime().exec(command);\n    }\n}\n"), 0600)
	for _, args := range [][]string{{filepath.Join(jdk, "javac"), "-nowarn", "-d", classes, filepath.Join(src, "com", "example", "Runner.java")}, {filepath.Join(jdk, "jar"), "--create", "--file", jar, "-C", classes, "."}} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatal(args[0], err, string(out))
		}
	}
	raw, _ := os.ReadFile(jar)
	jvm, analyzed, err := analyzeJVM(ctx, filepath.Join(jdk, "java"), filepath.Join(tools, "spotbugs"), filepath.Join(tools, "findsecbugs.jar"), dir, "runner/runner-1.0.jar", raw)
	if err != nil || !analyzed || len(jvm) != 1 || jvm[0].ID != "CODE:spotbugs-COMMAND_INJECTION" || jvm[0].Package != "com/example/Runner.java" || jvm[0].Version != "5" {
		t.Fatal("sandboxed spotbugs", analyzed, err, jvm)
	}
	var module bytes.Buffer
	mz := zip.NewWriter(&module)
	for name, body := range map[string]string{
		"example.test/shell@v1.0.0/go.mod":   "module example.test/shell\n\ngo 1.22\n",
		"example.test/shell@v1.0.0/shell.go": "package shell\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\n// Handler runs the command a request names.\nfunc Handler(w http.ResponseWriter, r *http.Request) {\n\t_ = exec.Command(\"sh\", \"-c\", r.URL.Query().Get(\"cmd\")).Run()\n}\n",
	} {
		w, _ := mz.Create(name)
		w.Write([]byte(body))
	}
	mz.Close()
	goCode, analyzed, err := analyzeGo(ctx, filepath.Join(tools, "gosec"), filepath.Join(tools, "go", "bin", "go"), dir, "example.test/shell/@v/v1.0.0.zip", module.Bytes())
	if err != nil || !analyzed || len(goCode) != 2 || goCode[0].ID != "CODE:gosec-G204" || goCode[1].ID != "CODE:gosec-G702" || goCode[1].Package != "example.test/shell@v1.0.0/shell.go" || goCode[1].Severity != "high" {
		t.Fatal("sandboxed gosec", analyzed, err, goCode)
	}
	t.Logf("Landlock ABI %d: syft, osv-scanner, gitleaks, eslint, spotbugs and gosec ran confined; %d secret finding(s)", abi, len(secrets))
}
