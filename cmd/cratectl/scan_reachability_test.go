// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// govulncheck 1.11.0's binary-mode stream for an executable that calls the
// vulnerable function, recorded from a real run.
const calledStream = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","scan_level":"symbol","scan_mode":"binary"}}
{"osv":{"id":"GO-2022-1059","aliases":["CVE-2022-32149","GHSA-69ch-w2m2-3vjp"],"summary":"Denial of service via crafted Accept-Language header in golang.org/x/text/language"}}
{"finding":{"osv":"GO-2022-1059","fixed_version":"v0.3.8","trace":[{"module":"golang.org/x/text","version":"v0.3.7"}]}}
{"finding":{"osv":"GO-2022-1059","fixed_version":"v0.3.8","trace":[{"module":"golang.org/x/text","version":"v0.3.7","package":"golang.org/x/text/language"}]}}
{"finding":{"osv":"GO-2022-1059","fixed_version":"v0.3.8","trace":[{"module":"golang.org/x/text","version":"v0.3.7","package":"golang.org/x/text/language","function":"ParseAcceptLanguage"}]}}
`

func TestParseGovulncheckKeepsStrongestEvidence(t *testing.T) {
	analysis, err := parseGovulncheck([]byte(calledStream))
	if err != nil {
		t.Fatal(err)
	}
	r := analysis["GO-2022-1059"]
	if r == nil || r.Level != "called" || r.Trace != "govulncheck: golang.org/x/text/language.ParseAcceptLanguage" || r.Module != "golang.org/x/text" || len(r.Aliases) != 2 {
		t.Fatalf("%+v", r)
	}
	imported, _ := parseGovulncheck([]byte(calledStream[:strings.LastIndex(calledStream, `{"finding"`)]))
	if r := imported["GO-2022-1059"]; r == nil || r.Level != "imported" {
		t.Fatalf("imported %+v", r)
	}
	// An advisory that is only described, with no finding, is absent.
	only, _ := parseGovulncheck([]byte(`{"osv":{"id":"GO-2024-0001"}}`))
	if len(only) != 0 {
		t.Fatal(only)
	}
	if _, err := parseGovulncheck([]byte(`{"finding":`)); err == nil {
		t.Fatal("truncated output parsed")
	}
}

func TestAnnotateReachabilityMatchesAliasesAndAddsMissing(t *testing.T) {
	findings := []store.Finding{
		{ID: "GHSA-69ch-w2m2-3vjp", Aliases: []string{"CVE-2022-32149"}, Package: "golang.org/x/text", CVSS: 7.5},
		{ID: "GHSA-other", Package: "example.com/lib", CVSS: 9},
		{Kind: "secret", ID: "SECRET:github-pat"},
	}
	analysis := map[string]*reachability{
		"GO-2022-1059": {Level: "imported", Trace: "govulncheck: golang.org/x/text/language", Aliases: []string{"CVE-2022-32149", "GHSA-69ch-w2m2-3vjp"}},
		"GO-2023-9999": {Level: "called", Trace: "govulncheck: net/http.Serve", Module: "stdlib", Version: "v1.20.0"},
	}
	out := annotateReachability(findings, analysis)
	if out[0].Reachability != "imported" || out[1].Reachability != "" || out[2].Reachability != "" || len(out) != 4 {
		t.Fatalf("%+v", out)
	}
	if added := out[3]; added.ID != "GO-2023-9999" || added.Reachability != "called" || added.CVSS != -1 || added.PURL != "pkg:golang/stdlib@v1.20.0" {
		t.Fatalf("%+v", added)
	}
}

func TestStageGoVulnDBWritesGovulncheckLayout(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "all.zip")
	f, _ := os.Create(archive)
	z := zip.NewWriter(f)
	for name, body := range map[string]string{
		"a.json": `{"id":"GO-2022-1059","modified":"2024-01-02T00:00:00Z","affected":[{"package":{"name":"golang.org/x/text","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.8"}]}]}]}`,
		"b.json": `{"id":"GHSA-xxxx-yyyy-zzzz","modified":"2025-01-01T00:00:00Z","affected":[]}`,
		"c.txt":  `ignored`,
	} {
		w, _ := z.Create(name)
		w.Write([]byte(body))
	}
	z.Close()
	f.Close()
	target := filepath.Join(dir, "db")
	if err := stageGoVulnDB(archive, target); err != nil {
		t.Fatal(err)
	}
	var modules []struct {
		Path  string `json:"path"`
		Vulns []struct {
			ID, Fixed string
		} `json:"vulns"`
	}
	raw, _ := os.ReadFile(filepath.Join(target, "index", "modules.json"))
	if json.Unmarshal(raw, &modules) != nil || len(modules) != 1 || modules[0].Path != "golang.org/x/text" || modules[0].Vulns[0].ID != "GO-2022-1059" || modules[0].Vulns[0].Fixed != "0.3.8" {
		t.Fatal(string(raw))
	}
	if _, err := os.Stat(filepath.Join(target, "ID", "GO-2022-1059.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "ID", "GHSA-xxxx-yyyy-zzzz.json")); err == nil {
		t.Fatal("a non-Go advisory was staged")
	}
	db, _ := os.ReadFile(filepath.Join(target, "index", "db.json"))
	if string(db) != `{"modified":"2024-01-02T00:00:00Z"}` {
		t.Fatal(string(db))
	}
}

func TestGoExecutableReadsBuildInfoOnly(t *testing.T) {
	self, _ := os.Executable()
	raw, _ := os.ReadFile(self)
	if !goExecutable(raw) || goExecutable([]byte("#!/bin/sh\necho hi\n")) {
		t.Fatal("Go executable detection")
	}
}
