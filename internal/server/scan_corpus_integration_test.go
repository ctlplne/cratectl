//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The candidate CLI measures stock osv-scanner and gitleaks against a
// labeled corpus: one case of each outcome against labeled fixture
// advisories, an ecosystem with no offline database reported as uncovered
// rather than clean, and secret cases generated from templates. The tallies,
// feed freshness and resource use are exact or present.
func TestScanCorpusMeasuresStockScanners(t *testing.T) {
	scanner, gitleaks := osvScannerTool(t), gitleaksTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	private := t.TempDir()
	db := filepath.Join(private, "db")
	os.MkdirAll(filepath.Join(db, "osv-scalibr", "npm"), 0700)
	os.WriteFile(filepath.Join(db, "osv-scalibr", "npm", "all.zip"), osvArchive(t,
		osvAdvisory("GHSA-tptp-tptp-tptp", "CVE-2099-0101", "found-pkg", "2.0.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
		osvAdvisory("GHSA-fpfp-fpfp-fpfp", "CVE-2099-0102", "overbroad-pkg", "9.0.0", "")), 0600)
	// A standard-library advisory, fixed in Go 1.14.7. syft writes the
	// library's version as go1.14.6; DEFECT.0205 matched every such advisory
	// against every Go executable.
	os.MkdirAll(filepath.Join(db, "osv-scalibr", "Go"), 0700)
	os.WriteFile(filepath.Join(db, "osv-scalibr", "Go", "all.zip"), osvArchive(t,
		`{"schema_version":"1.6.0","id":"GO-2099-0201","modified":"2026-12-01T00:00:00Z","published":"2026-11-01T00:00:00Z","summary":"labeled fixture advisory","aliases":["CVE-2099-0201"],`+
			`"affected":[{"package":{"ecosystem":"Go","name":"stdlib","purl":"pkg:golang/stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.14.7"}]}]}]}`), 0600)
	cases := []map[string]any{
		{"id": "found", "advisory": "GHSA-tptp-tptp-tptp", "ecosystem": "npm", "package": "found-pkg", "version": "1.0.0", "purl": "pkg:npm/found-pkg@1.0.0", "expect": "present"},
		{"id": "fixed", "advisory": "GHSA-tptp-tptp-tptp", "ecosystem": "npm", "package": "found-pkg", "version": "2.0.0", "purl": "pkg:npm/found-pkg@2.0.0", "expect": "absent"},
		{"id": "missing-advisory", "advisory": "GHSA-fnfn-fnfn-fnfn", "aliases": []string{"CVE-2099-0103"}, "ecosystem": "npm", "package": "unknown-pkg", "version": "1.0.0", "purl": "pkg:npm/unknown-pkg@1.0.0", "expect": "present"},
		{"id": "overbroad", "advisory": "GHSA-fpfp-fpfp-fpfp", "ecosystem": "npm", "package": "overbroad-pkg", "version": "3.0.0", "purl": "pkg:npm/overbroad-pkg@3.0.0", "expect": "absent"},
		{"id": "no-database", "advisory": "GHSA-pypi-pypi-pypi", "ecosystem": "PyPI", "package": "somepkg", "version": "1.0", "purl": "pkg:pypi/somepkg@1.0", "expect": "present"},
		{"id": "stdlib-affected", "advisory": "GO-2099-0201", "ecosystem": "Go", "package": "stdlib", "version": "go1.14.6", "purl": "pkg:golang/stdlib@1.14.6", "expect": "present"},
		{"id": "stdlib-current", "advisory": "GO-2099-0201", "ecosystem": "Go", "package": "stdlib", "version": "go1.27.5", "purl": "pkg:golang/stdlib@1.27.5", "expect": "absent"},
	}
	secrets := []map[string]any{
		{"id": "pat", "file": "config.js", "template": "const token = \"ghp_{{base62:36}}\";\n", "rule": "github-pat", "expect": "present"},
		{"id": "placeholder", "file": "README.md", "template": "Set the token to ghp_<your-token-here>.\n", "expect": "absent"},
	}
	corpus, _ := json.Marshal(map[string]any{"version": 1, "name": "fixture", "label_source": "labeled fixture", "cases": cases, "secrets": secrets})
	corpusFile := filepath.Join(private, "corpus.json")
	os.WriteFile(corpusFile, corpus, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	gitleaksRaw, _ := os.ReadFile(gitleaks)
	var out, errOut bytes.Buffer
	cmd := exec.Command(filepath.Join(binaries, "cratectl"), "scan-corpus", "--corpus", corpusFile, "--osv-db", db,
		"--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw), "--gitleaks", gitleaks, "--gitleaks-sha256", crypt.Digest(gitleaksRaw))
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatal(err, errOut.String())
	}
	var report struct {
		Vulnerabilities struct {
			Total       map[string]float64            `json:"total"`
			ByEcosystem map[string]map[string]float64 `json:"by_ecosystem"`
			Feed        map[string]map[string]any     `json:"feed"`
		} `json:"vulnerabilities"`
		Secrets  map[string]float64  `json:"secrets"`
		Outcomes []map[string]string `json:"outcomes"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err, out.String())
	}
	total := report.Vulnerabilities.Total
	if total["cases"] != 7 || total["true_positive"] != 2 || total["false_negative"] != 1 || total["false_positive"] != 1 || total["true_negative"] != 2 || total["uncovered"] != 1 ||
		total["precision"] != 2.0/3 || total["recall"] != 2.0/3 {
		t.Fatal("vulnerability tally", out.String())
	}
	npm := report.Vulnerabilities.ByEcosystem["npm"]
	if npm["seconds"] <= 0 || (os.Getenv("GOOS") != "windows" && npm["peak_rss_bytes"] <= 0) {
		t.Fatal("resource use", npm)
	}
	if feed := report.Vulnerabilities.Feed["npm"]; feed["entries"] != float64(2) || feed["newest_modified"] != "2026-12-01T00:00:00Z" {
		t.Fatal("freshness", feed)
	}
	if s := report.Secrets; s["true_positive"] != 1 || s["true_negative"] != 1 || s["false_positive"] != 0 || s["false_negative"] != 0 {
		t.Fatal("secret tally", out.String())
	}
	outcomes := map[string]string{}
	for _, o := range report.Outcomes {
		outcomes[o["id"]] = o["outcome"]
	}
	if outcomes["missing-advisory"] != "false_negative" || outcomes["overbroad"] != "false_positive" || outcomes["no-database"] != "uncovered" || len(outcomes) != 3 {
		t.Fatal("outcomes", outcomes)
	}
	if strings.Contains(out.String(), "ghp_") {
		t.Fatal("the report echoed a generated credential")
	}
}

// The two labeled corpora, whose labels come from GitHub's reviewed advisories,
// are measured against the advisories that osv.dev publishes today. Every
// ecosystem of the corpora is covered and no scan fails. At least 95 of 100
// reports are right and at least 95 of 100 vulnerable versions are found; a few
// may differ, because the two curations are independent and both go on changing.
// The secret detector finds every secret. Its one false alarm is the example of a
// webhook in Slack's documentation, which has the form of a real one.
func TestLabeledCorporaWithCurrentAdvisories(t *testing.T) {
	scanner, gitleaks, curl := osvScannerTool(t), gitleaksTool(t), stockTool(t, "curl")
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	private := t.TempDir()
	run := func(program string, args ...string) []byte {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := exec.CommandContext(t.Context(), program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatal(filepath.Base(program), err, errOut.String())
		}
		return out.Bytes()
	}
	db := filepath.Join(private, "db")
	for _, ecosystem := range []string{"Go", "Maven", "NuGet", "Packagist", "PyPI", "RubyGems", "crates.io", "npm"} {
		run(curl, "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "--retry", "4", "--max-time", "900", "--max-filesize", "536870912", "--create-dirs",
			"--output", filepath.Join(db, "osv-scalibr", ecosystem, "all.zip"), "https://osv-vulnerabilities.storage.googleapis.com/"+ecosystem+"/all.zip")
	}
	tools := []string{"--osv-db", db}
	for flag, tool := range map[string]string{"osv-scanner": scanner, "gitleaks": gitleaks} {
		raw, err := os.ReadFile(tool)
		if err != nil {
			t.Fatal(err)
		}
		tools = append(tools, "--"+flag, tool, "--"+flag+"-sha256", crypt.Digest(raw))
	}
	for half, secrets := range map[string]int{"h1": 31, "h2": 0} {
		file := filepath.Join(root, "docs/qualification/scan-corpus/github-advisories-2025-"+half+".json")
		var corpus struct{ Cases, Secrets []struct{ Ecosystem string } }
		if raw, err := os.ReadFile(file); err != nil || json.Unmarshal(raw, &corpus) != nil || len(corpus.Cases) < 100 {
			t.Fatal("corpus", half, err, len(corpus.Cases))
		}
		raw := run(filepath.Join(binaries, "cratectl"), append([]string{"scan-corpus", "--corpus", file}, tools...)...)
		var report struct {
			Vulnerabilities struct{ Total map[string]float64 }
			Secrets         map[string]float64
			Outcomes        []map[string]string
		}
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err, string(raw))
		}
		total := report.Vulnerabilities.Total
		t.Log(half, total, "secrets", report.Secrets, "wrong", report.Outcomes)
		if total["cases"] != float64(len(corpus.Cases)) || total["uncovered"] != 0 || total["failed"] != 0 || total["precision"] < 0.95 || total["recall"] < 0.95 {
			t.Error("the vulnerabilities of", half, total)
		}
		if s := report.Secrets; len(corpus.Secrets) != secrets || s["cases"] != float64(secrets) || s["false_negative"]+s["failed"]+s["uncovered"] != 0 || s["false_positive"] > 1 {
			t.Error("the secrets of", half, len(corpus.Secrets), s)
		}
	}
}
