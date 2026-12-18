// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// JavaScript code analysis (ADR 0188): ESLint with eslint-plugin-security,
// both maintained, installed with npm ci --ignore-scripts from the lockfile
// this binary carries. ESLint parses each file; nothing in a package is
// loaded or run. The configuration is the agent's own, written for each
// package, inline directives in the package are ignored, and no file the
// package carries configures ESLint.

const (
	eslintVersion         = "10.17.0"
	eslintSecurityVersion = "4.2.1"
	eslintMetadataLimit   = 1 << 20
	eslintModuleDirs      = 1000
)

//go:embed eslint/package.json
var eslintPackageJSON []byte

//go:embed eslint/package-lock.json
var eslintPackageLock []byte

// eslintRule is how a report of one eslint-plugin-security rule becomes a
// finding. The plugin publishes no severities, confidences or CWEs; these
// are cratectl's assessment (ADR 0188). detect-object-injection is not run:
// it reports nearly every computed property access.
type eslintRule struct{ severity, confidence, cwe string }

var eslintRules = map[string]eslintRule{
	"detect-child-process":                  {"high", "medium", "CWE-78"},
	"detect-eval-with-expression":           {"high", "medium", "CWE-95"},
	"detect-bidi-characters":                {"high", "high", "CWE-451"},
	"detect-invisible-characters":           {"high", "medium", "CWE-451"},
	"detect-non-literal-require":            {"medium", "low", "CWE-829"},
	"detect-unsafe-regex":                   {"medium", "medium", "CWE-1333"},
	"detect-buffer-noassert":                {"medium", "medium", "CWE-119"},
	"detect-no-csrf-before-method-override": {"medium", "medium", "CWE-352"},
	"detect-disable-mustache-escape":        {"medium", "high", "CWE-79"},
	"detect-non-literal-regexp":             {"low", "low", "CWE-1333"},
	"detect-new-buffer":                     {"low", "medium", "CWE-908"},
	"detect-pseudoRandomBytes":              {"low", "medium", "CWE-338"},
	"detect-possible-timing-attacks":        {"low", "low", "CWE-208"},
	"detect-non-literal-fs-filename":        {"low", "low", "CWE-22"},
}

// checkESLint verifies a pinned Node.js and an ESLint installation made from
// this binary's lockfile, and names them for the scan's evidence.
func checkESLint(node, nodeSHA, dir string) (string, error) {
	raw, err := os.ReadFile(node)
	if !filepath.IsAbs(node) || err != nil || crypt.Digest(raw) != nodeSHA {
		return "", errors.New("the policy analyzes JavaScript: supply an absolute node path matching node-sha256")
	}
	lock, err := os.ReadFile(filepath.Join(dir, "package-lock.json"))
	if !filepath.IsAbs(dir) || err != nil || !bytes.Equal(lock, eslintPackageLock) {
		return "", errors.New("the policy analyzes JavaScript: supply an absolute eslint directory installed with npm ci --ignore-scripts from the manifest cratectl eslint-manifest writes")
	}
	for name, want := range map[string]string{"eslint": eslintVersion, "eslint-plugin-security": eslintSecurityVersion} {
		raw, err := os.ReadFile(filepath.Join(dir, "node_modules", name, "package.json"))
		var manifest struct {
			Version string `json:"version"`
		}
		if err != nil || json.Unmarshal(raw, &manifest) != nil || manifest.Version != want {
			return "", fmt.Errorf("the eslint directory does not hold %s %s", name, want)
		}
	}
	cmd := exec.Command(node, filepath.Join(dir, "node_modules", "eslint", "bin", "eslint.js"), "--version")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "NO_COLOR=1"}
	version, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(version)) != "v"+eslintVersion {
		return "", errors.New("cannot read the eslint version")
	}
	nodeVersion, err := exec.Command(node, "--version").Output()
	if err != nil {
		return "", errors.New("cannot read the node version")
	}
	return "eslint " + eslintVersion + " with eslint-plugin-security " + eslintSecurityVersion + " on node " + strings.TrimPrefix(strings.TrimSpace(string(nodeVersion)), "v"), nil
}

// javaScriptSource keeps the members ESLint analyzes, and package.json
// files, whose "type" decides how .js files parse.
func javaScriptSource(name string) bool {
	switch path.Ext(name) {
	case ".js", ".cjs", ".mjs":
		return true
	}
	return path.Base(name) == "package.json"
}

// moduleTypes reads the "type" of each package.json under src, by the
// slash-separated directory that holds it ("" for src itself).
func moduleTypes(src string) (map[string]string, error) {
	types := map[string]string{}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "package.json" {
			return err
		}
		if len(types) >= eslintModuleDirs {
			return errors.New("the package holds too many package.json files")
		}
		raw, err := os.ReadFile(p)
		if err != nil || len(raw) > eslintMetadataLimit {
			return errors.New("a package.json exceeds the code-analysis limits")
		}
		var manifest struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(raw, &manifest)
		rel, _ := filepath.Rel(src, filepath.Dir(p))
		rel = filepath.ToSlash(rel)
		if rel == "." {
			rel = ""
		}
		types[rel] = "commonjs"
		if manifest.Type == "module" {
			types[rel] = "module"
		}
		return nil
	})
	return types, err
}

// globEscape escapes the characters a glob pattern treats specially.
func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\*?[]{}()!+@#`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// eslintConfig is the agent's flat configuration for one package. Each
// file parses as Node.js would load it: .mjs as a module, .cjs as CommonJS,
// and .js as the nearest package.json's "type" says (CommonJS without one).
func eslintConfig(plugin string, types map[string]string) []byte {
	quote := func(s string) string { raw, _ := json.Marshal(s); return string(raw) }
	rules := map[string]string{}
	for name := range eslintRules {
		rules["security/"+name] = "warn"
	}
	encoded, _ := json.Marshal(rules)
	var b strings.Builder
	b.WriteString("import security from " + quote(plugin) + ";\nexport default [\n")
	// Bundled dependencies are part of the package: analyze them too.
	b.WriteString(`  {ignores: ["!**/node_modules/"]},` + "\n")
	b.WriteString(`  {files: ["**/*.js", "**/*.cjs", "**/*.mjs"], linterOptions: {noInlineConfig: true, reportUnusedDisableDirectives: "off", reportUnusedInlineConfigs: "off"},` +
		` languageOptions: {ecmaVersion: "latest", sourceType: "commonjs", parserOptions: {ecmaFeatures: {jsx: true}}}, plugins: {security}, rules: ` + string(encoded) + "},\n")
	dirs := make([]string, 0, len(types))
	for dir := range types {
		dirs = append(dirs, dir)
	}
	// Shallower directories first, so a nested package.json overrides.
	depth := func(dir string) int {
		if dir == "" {
			return 0
		}
		return strings.Count(dir, "/") + 1
	}
	slices.SortFunc(dirs, func(x, y string) int {
		if c := depth(x) - depth(y); c != 0 {
			return c
		}
		return strings.Compare(x, y)
	})
	for _, dir := range dirs {
		// Patterns are relative to the configuration's directory, which
		// holds the package's sources under src.
		pattern := "src/**/*.js"
		if dir != "" {
			pattern = "src/" + globEscape(dir) + "/**/*.js"
		}
		b.WriteString("  {files: [" + quote(pattern) + "], languageOptions: {sourceType: " + quote(types[dir]) + "}},\n")
	}
	b.WriteString("  {files: [\"**/*.mjs\"], languageOptions: {sourceType: \"module\"}},\n")
	b.WriteString("  {files: [\"**/*.cjs\"], languageOptions: {sourceType: \"commonjs\"}},\n];\n")
	return []byte(b.String())
}

// analyzeJavaScript runs the pinned ESLint over a package's JavaScript. It
// returns no findings and false when the package holds none.
func analyzeJavaScript(ctx context.Context, node, eslint, dir, artifactPath string, content []byte) ([]store.Finding, bool, error) {
	work, err := os.MkdirTemp(dir, "javascript-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(work)
	src := filepath.Join(work, "src")
	if os.MkdirAll(src, 0700) != nil || os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil {
		return nil, false, errors.New("cannot create the code-analysis directory")
	}
	if _, err := extractSources(content, artifactPath, src, javaScriptSource); err != nil {
		return nil, false, err
	}
	sources := 0
	filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != "package.json" {
			sources++
		}
		return nil
	})
	if sources == 0 {
		return nil, false, nil
	}
	types, err := moduleTypes(src)
	if err != nil {
		return nil, false, err
	}
	plugin := (&url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(eslint, "node_modules", "eslint-plugin-security", "index.js"))}).String()
	config := filepath.Join(work, "eslint.config.mjs")
	if err := os.WriteFile(config, eslintConfig(plugin, types), 0600); err != nil {
		return nil, false, err
	}
	report := filepath.Join(work, "report.json")
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := scannerCommand(run, node, []string{dir, eslint}, work, filepath.Join(eslint, "node_modules", "eslint", "bin", "eslint.js"),
		"--config", config, "--format", "json", "--output-file", report, "src")
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin", "NO_COLOR=1"}
	stderr := &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = io.Discard, stderr
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case run.Err() != nil:
		return nil, true, errors.New("eslint exceeded its time limit")
	case err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1):
		return nil, true, errors.New("eslint failed")
	}
	raw, err := os.ReadFile(report)
	if err != nil || len(raw) > agentOutputLimit {
		return nil, true, errors.New("the eslint report could not be read")
	}
	findings, err := parseESLint(raw, src)
	return findings, true, err
}

// parseESLint turns an ESLint JSON report into code findings, one per file
// and rule with the first line and a count. A file ESLint could not parse
// was not analyzed: that is missing evidence, not a clean result.
func parseESLint(raw []byte, src string) ([]store.Finding, error) {
	var report []struct {
		FilePath string `json:"filePath"`
		Messages []struct {
			RuleID   *string `json:"ruleId"`
			Severity int     `json:"severity"`
			Fatal    bool    `json:"fatal"`
			Message  string  `json:"message"`
			Line     int     `json:"line"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, errors.New("the eslint report could not be read")
	}
	// ESLint reports resolved paths, such as /private/var for /var.
	bases := []string{src}
	if resolved, err := filepath.EvalSymlinks(src); err == nil && resolved != src {
		bases = append(bases, resolved)
	}
	relative := func(name string) string {
		for _, base := range bases {
			if rel, err := filepath.Rel(base, name); err == nil && rel != ".." && !strings.HasPrefix(filepath.ToSlash(rel), "../") {
				return truncate(filepath.ToSlash(rel), 512)
			}
		}
		return truncate(filepath.Base(name), 512)
	}
	unparsed, first := 0, ""
	type key struct{ file, id string }
	counts := map[key]int{}
	findings := []store.Finding{}
	index := map[key]int{}
	for _, file := range report {
		for _, m := range file.Messages {
			if m.Fatal || m.RuleID == nil && strings.HasPrefix(m.Message, "File ignored") {
				// A parse failure, or a file ESLint did not analyze.
				if unparsed++; first == "" {
					first = relative(file.FilePath) + ": " + truncate(m.Message, 200)
				}
				continue
			}
			if m.RuleID == nil {
				// A notice, such as that the package's own inline
				// configuration has no effect.
				continue
			}
			name, ok := strings.CutPrefix(*m.RuleID, "security/")
			rule, known := eslintRules[name]
			if !ok || !known {
				continue
			}
			if name == "detect-child-process" && strings.HasPrefix(m.Message, "Found require(") {
				// Loading child_process alone is not a risky call.
				rule = eslintRule{"low", "low", rule.cwe}
				name += "-require"
			}
			k := key{relative(file.FilePath), name}
			if counts[k]++; counts[k] > 1 {
				continue
			}
			index[k] = len(findings)
			findings = append(findings, store.Finding{Kind: "code", ID: "CODE:eslint-" + name, Package: k.file, Version: strconv.Itoa(m.Line), CVSS: -1,
				Summary: truncate("security/"+strings.TrimSuffix(name, "-require")+": "+m.Message, 512), Severity: rule.severity, Confidence: rule.confidence, Aliases: []string{rule.cwe}})
			if len(findings) > store.MaxScanFindings {
				return nil, errors.New("too many code-analysis findings")
			}
		}
	}
	if unparsed > 0 {
		return nil, fmt.Errorf("eslint could not analyze %d files, first %s", unparsed, first)
	}
	for k, n := range counts {
		if n > 1 {
			findings[index[k]].Summary = truncate(findings[index[k]].Summary, 460) + " (" + strconv.Itoa(n) + " occurrences in this file)"
		}
	}
	return findings, nil
}

// runESLintManifest writes the manifest and lockfile a JavaScript analyzer
// installation is made from: npm ci --ignore-scripts in that directory.
func runESLintManifest(args []string, out io.Writer) error {
	f := flag.NewFlagSet("eslint-manifest", flag.ContinueOnError)
	directory := f.String("output", "", "new or empty directory for package.json and package-lock.json")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *directory == "" {
		return errors.New("supply --output DIRECTORY")
	}
	if err := os.MkdirAll(*directory, 0700); err != nil {
		return err
	}
	for name, raw := range map[string][]byte{"package.json": eslintPackageJSON, "package-lock.json": eslintPackageLock} {
		if err := configfile.WriteNewPrivateThen(filepath.Join(*directory, name), raw, func() error { return nil }); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(map[string]string{"directory": *directory, "eslint": eslintVersion, "eslint-plugin-security": eslintSecurityVersion,
		"install": "npm ci --ignore-scripts --no-audit --no-fund"})
}
