// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const gosecReport = `{
	"Golang errors": {"/work/src/example.com/m@v1.0.0/deps/deps.go": [{"line": 4, "column": 2, "error": "could not import github.com/example/missing (invalid package name: \"\")"}]},
	"Issues": [
		{"severity": "HIGH", "confidence": "HIGH", "cwe": {"id": "78"}, "rule_id": "G702", "details": "Command injection via taint analysis", "file": "/work/src/example.com/m@v1.0.0/web/web.go", "line": "14"},
		{"severity": "MEDIUM", "confidence": "HIGH", "cwe": {"id": "78"}, "rule_id": "G204", "details": "Subprocess launched with variable", "file": "/work/src/example.com/m@v1.0.0/web/web.go", "line": "14"},
		{"severity": "MEDIUM", "confidence": "HIGH", "cwe": {"id": "78"}, "rule_id": "G204", "details": "Subprocess launched with variable", "file": "/work/src/example.com/m@v1.0.0/web/web.go", "line": "9-10"},
		{"severity": "HIGH", "confidence": "MEDIUM", "cwe": {"id": "190"}, "rule_id": "G115", "details": "integer overflow conversion", "file": "/work/src/example.com/m@v1.0.0/web/web.go", "line": "20"},
		{"severity": "MEDIUM", "confidence": "HIGH", "cwe": {"id": "328"}, "rule_id": "G401", "details": "Use of weak cryptographic primitive", "file": "/private/work/src/example.com/m@v1.0.0/hash.go", "line": "7"}
	],
	"Stats": {"files": 3, "lines": 40, "nosec": 0, "found": 5}
}`

func TestParseGosecReadsIssuesAndToleratesOnlyUnresolvedImports(t *testing.T) {
	issues, files, err := parseGosec([]byte(gosecReport), []string{"/work/src", "/private/work/src"})
	if err != nil || files != 3 || len(issues) != 5 {
		t.Fatal(issues, files, err)
	}
	if i := issues[0]; i.file != "example.com/m@v1.0.0/web/web.go" || i.rule != "G702" || i.line != "14" || i.confidence != "high" || i.cwe != "78" {
		t.Fatal("issue", i)
	}
	if issues[2].line != "9" || issues[4].file != "example.com/m@v1.0.0/hash.go" {
		t.Fatal("line range or second base", issues[2], issues[4])
	}
	for name, c := range map[string]struct{ report, want string }{
		"syntax error": {strings.Replace(gosecReport, `could not import github.com/example/missing (invalid package name: \"\")`, `/work/src/example.com/m@v1.0.0/deps/deps.go:3:14: expected ')', found '{'`, 1),
			"gosec could not analyze the module: example.com/m@v1.0.0/deps/deps.go:3:14: expected ')', found '{'"},
		"newer go":      {`{"Golang errors": {"pkg": [{"error": "loading files from package \"pkg\": err: exit status 1: stderr: go: go.mod requires go >= 1.99"}]}, "Issues": [], "Stats": {"files": 0}}`, "go.mod requires go >= 1.99"},
		"no stats":      {`{"Issues": []}`, "could not be read"},
		"not json":      {`[gosec] Checking package`, "could not be read"},
		"outside files": {strings.Replace(gosecReport, "/private/work/src/", "/elsewhere/", 1), "outside the module"},
	} {
		if _, _, err := parseGosec([]byte(c.report), []string{"/work/src", "/private/work/src"}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatal(name, err)
		}
	}
}

func TestGosecFindingsKeepOnePerFileAndRule(t *testing.T) {
	issues, _, _ := parseGosec([]byte(gosecReport), []string{"/work/src", "/private/work/src"})
	findings, err := gosecFindings(issues)
	if err != nil || len(findings) != 3 {
		t.Fatal(findings, err)
	}
	byID := map[string]int{}
	for n, f := range findings {
		byID[f.ID] = n
	}
	if _, ok := byID["CODE:gosec-G115"]; ok {
		t.Fatal("a rule the agent does not run was reported")
	}
	taint := findings[byID["CODE:gosec-G702"]]
	if taint.Kind != "code" || taint.Severity != "high" || taint.Confidence != "high" || taint.Version != "14" || taint.Aliases[0] != "CWE-78" || taint.Package != "example.com/m@v1.0.0/web/web.go" {
		t.Fatal("taint finding", taint)
	}
	command := findings[byID["CODE:gosec-G204"]]
	if command.Severity != "medium" || command.Version != "9" || !strings.HasSuffix(command.Summary, "(2 occurrences in this file)") {
		t.Fatal("pattern finding", command)
	}
	if weak := findings[byID["CODE:gosec-G401"]]; weak.Severity != "medium" || weak.Confidence != "high" || weak.Aliases[0] != "CWE-328" {
		t.Fatal("weak crypto", weak)
	}
}

func TestGoModuleArchivesAndPins(t *testing.T) {
	for p, want := range map[string]bool{"example.com/m/@v/v1.0.0.zip": true, "example.com/m/@v/v1.0.0.mod": false, "pkgs/m-1.0.0.zip": false} {
		if goModuleArchive(p) != want {
			t.Fatal(p)
		}
	}
	for name, want := range map[string]string{"example.com/m@v1.0.0/go.mod": "go.mod", "example.com/a/b@v1.2.3/vendor/x/x.go": "vendor/x/x.go", "example.com/m@v1.0.0/": "", "plain/file.go": ""} {
		if rest, ok := moduleFile(name); rest != want || ok != (want != "") {
			t.Fatal("module file", name, rest, ok)
		}
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "gosec")
	os.WriteFile(tool, []byte("not gosec"), 0700)
	for _, args := range [][4]string{{tool, "00", tool, "00"}, {"gosec", "00", tool, "00"}} {
		if _, err := checkGosec(args[0], args[1], args[2], args[3]); err == nil || !strings.Contains(err.Error(), "gosec-sha256") {
			t.Fatal("accepted unpinned tools", args, err)
		}
	}
	if len(gosecRules) < 50 || gosecRules["G104"] != "" || gosecRules["G115"] != "" || gosecRules["G101"] != "" || gosecRules["G702"] != "high" {
		t.Fatal("rule table")
	}
}
