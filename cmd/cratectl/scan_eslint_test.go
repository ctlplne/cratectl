// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func TestParseESLintMapsAndAggregatesFindings(t *testing.T) {
	src := t.TempDir()
	file := func(name string) string { return filepath.Join(src, name) }
	report, _ := json.Marshal([]map[string]any{
		{"filePath": file("package/index.js"), "messages": []map[string]any{
			{"ruleId": "security/detect-child-process", "severity": 1, "message": "Found child_process.exec() with non Literal first argument", "line": 4},
			{"ruleId": "security/detect-child-process", "severity": 1, "message": "Found child_process.exec() with non Literal first argument", "line": 9},
			{"ruleId": "security/detect-child-process", "severity": 1, "message": `Found require("child_process")`, "line": 1},
			{"ruleId": nil, "severity": 1, "message": "'/*eslint-disable*/' has no effect because you have 'noInlineConfig' setting in your config.", "line": 1},
			{"ruleId": "security/detect-object-injection", "severity": 1, "message": "Generic Object Injection Sink", "line": 5},
		}},
		{"filePath": file("package/lib/re.js"), "messages": []map[string]any{
			{"ruleId": "security/detect-non-literal-regexp", "severity": 1, "message": "Found non-literal argument to RegExp Constructor", "line": 2},
		}},
	})
	findings, err := parseESLint(report, src)
	if err != nil || len(findings) != 3 {
		t.Fatal("findings", findings, err)
	}
	exec, required, regexp := findings[0], findings[1], findings[2]
	if exec.ID != "CODE:eslint-detect-child-process" || exec.Kind != "code" || exec.Package != "package/index.js" || exec.Version != "4" || exec.Severity != "high" ||
		exec.Confidence != "medium" || len(exec.Aliases) != 1 || exec.Aliases[0] != "CWE-78" || !strings.HasSuffix(exec.Summary, "(2 occurrences in this file)") {
		t.Fatal("exec finding", exec)
	}
	if required.ID != "CODE:eslint-detect-child-process-require" || required.Severity != "low" || required.Confidence != "low" || required.Version != "1" {
		t.Fatal("loading child_process alone", required)
	}
	if regexp.ID != "CODE:eslint-detect-non-literal-regexp" || regexp.Package != "package/lib/re.js" || regexp.Severity != "low" || regexp.Aliases[0] != "CWE-1333" {
		t.Fatal("regexp finding", regexp)
	}
	if empty, err := parseESLint([]byte(`[]`), src); err != nil || len(empty) != 0 {
		t.Fatal("empty report", empty, err)
	}
}

func TestParseESLintRefusesUnanalyzedFiles(t *testing.T) {
	src := t.TempDir()
	for name, messages := range map[string][]map[string]any{
		"parse error":  {{"ruleId": nil, "fatal": true, "severity": 2, "message": "Parsing error: Unexpected token (", "line": 1}},
		"ignored file": {{"ruleId": nil, "severity": 1, "message": "File ignored because of a matching ignore pattern.", "line": 0}},
	} {
		report, _ := json.Marshal([]map[string]any{
			{"filePath": filepath.Join(src, "package/ok.js"), "messages": []map[string]any{}},
			{"filePath": filepath.Join(src, "package/bad.js"), "messages": messages},
		})
		if _, err := parseESLint(report, src); err == nil || !strings.Contains(err.Error(), "could not analyze 1 files, first package/bad.js: ") {
			t.Fatal(name, err)
		}
	}
	for _, raw := range []string{"", "{}", "[{\"messages\": 5}]"} {
		if _, err := parseESLint([]byte(raw), src); err == nil {
			t.Fatal("accepted an unreadable report", raw)
		}
	}
}

func TestESLintConfigFollowsNodeModuleTypes(t *testing.T) {
	config := string(eslintConfig("file:///opt/eslint/node_modules/eslint-plugin-security/index.js", map[string]string{
		"package": "module", "package/legacy": "commonjs", "": "commonjs", "odd[dir]{x}": "module",
	}))
	for _, want := range []string{
		`import security from "file:///opt/eslint/node_modules/eslint-plugin-security/index.js";`,
		`{ignores: ["!**/node_modules/"]}`,
		`noInlineConfig: true`,
		`sourceType: "commonjs", parserOptions: {ecmaFeatures: {jsx: true}}`,
		`"security/detect-child-process":"warn"`,
		`{files: ["src/odd\\[dir\\]\\{x\\}/**/*.js"], languageOptions: {sourceType: "module"}}`,
	} {
		if !strings.Contains(config, want) {
			t.Fatal("missing", want, config)
		}
	}
	if strings.Contains(config, "detect-object-injection") {
		t.Fatal("ran detect-object-injection", config)
	}
	// Shallower package.json files first, so the nearest one wins; .mjs
	// and .cjs files keep their fixed types last.
	order := []string{`"src/**/*.js"], languageOptions: {sourceType: "commonjs"}`, `"src/package/**/*.js"], languageOptions: {sourceType: "module"}`,
		`"src/package/legacy/**/*.js"], languageOptions: {sourceType: "commonjs"}`, `"**/*.mjs"], languageOptions: {sourceType: "module"}`, `"**/*.cjs"], languageOptions: {sourceType: "commonjs"}`}
	last := -1
	for _, part := range order {
		at := strings.Index(config, part)
		if at <= last {
			t.Fatal("out of order", part, config)
		}
		last = at
	}
}

func TestModuleTypesReadNearestPackageManifests(t *testing.T) {
	src := t.TempDir()
	for name, body := range map[string]string{
		"package/package.json":        `{"name": "x", "type": "module"}`,
		"package/legacy/package.json": `{"type": "commonjs"}`,
		"package/plain/package.json":  `not json`,
		"package/index.js":            "export default 1\n",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0700)
		os.WriteFile(filepath.Join(src, name), []byte(body), 0600)
	}
	types, err := moduleTypes(src)
	if err != nil || len(types) != 3 || types["package"] != "module" || types["package/legacy"] != "commonjs" || types["package/plain"] != "commonjs" {
		t.Fatal(types, err)
	}
	os.WriteFile(filepath.Join(src, "package", "package.json"), bytes.Repeat([]byte(" "), eslintMetadataLimit+1), 0600)
	if _, err := moduleTypes(src); err == nil {
		t.Fatal("read an oversized package.json")
	}
	for name, want := range map[string]bool{"a/index.js": true, "b.cjs": true, "c.mjs": true, "package.json": true, "x/package.json": true, "d.ts": false, "e.py": false, "f.json": false} {
		if javaScriptSource(name) != want {
			t.Fatal("source selection", name)
		}
	}
}

func TestCheckESLintRefusesUnpinnedInstallations(t *testing.T) {
	dir := t.TempDir()
	node := filepath.Join(dir, "node")
	os.WriteFile(node, []byte("not node"), 0700)
	if _, err := checkESLint(node, "0000", dir); err == nil || !strings.Contains(err.Error(), "node-sha256") {
		t.Fatal("accepted an unpinned node", err)
	}
	if _, err := checkESLint("node", "", dir); err == nil {
		t.Fatal("accepted a relative node path")
	}
	raw, _ := os.ReadFile(node)
	digest := crypt.Digest(raw)
	os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion": 3}`), 0600)
	if _, err := checkESLint(node, digest, dir); err == nil || !strings.Contains(err.Error(), "eslint-manifest") {
		t.Fatal("accepted another lockfile", err)
	}
	os.WriteFile(filepath.Join(dir, "package-lock.json"), eslintPackageLock, 0600)
	if _, err := checkESLint(node, digest, dir); err == nil || !strings.Contains(err.Error(), "does not hold eslint") {
		t.Fatal("accepted a directory without the installation", err)
	}
}

func TestESLintManifestWritesThePinnedLockfile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "analyzer")
	var out bytes.Buffer
	if err := runESLintManifest([]string{"--output", dir}, &out); err != nil || !strings.Contains(out.String(), eslintVersion) {
		t.Fatal(err, out.String())
	}
	for name, want := range map[string][]byte{"package.json": eslintPackageJSON, "package-lock.json": eslintPackageLock} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal(name, err)
		}
	}
	var manifest struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if json.Unmarshal(eslintPackageJSON, &manifest) != nil || manifest.Dependencies["eslint"] != eslintVersion || manifest.Dependencies["eslint-plugin-security"] != eslintSecurityVersion {
		t.Fatal("the manifest pins other versions", manifest)
	}
	if err := runESLintManifest([]string{"--output", dir}, &out); err == nil {
		t.Fatal("overwrote an existing manifest")
	}
}
