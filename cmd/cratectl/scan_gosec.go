// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Go source analysis (ADR 0195): gosec, maintained by the securego project,
// analyzes a Go module's source with the go command's syntax and type
// information, without building or running it. The agent analyzes module
// archives (MODULE/@v/VERSION.zip) without their vendor directories, with
// the go command offline and none of the module's dependencies: a package
// whose imports cannot be resolved still gets gosec's syntax rules, but not
// its SSA and taint rules. The module is analyzed as it builds for Linux,
// macOS and Windows, so files constrained to one of them are analyzed too.
// #nosec and gosec:disable annotations are ignored. Any Go error other than
// an unresolved import fails the scan.

const gosecVersion = "2.30.0"

var goAnalysisPlatforms = [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}}

// gosecRules are the rules the agent runs and cratectl's severity for each;
// a finding keeps gosec's confidence. Rules that report correctness rather
// than security (G104, G109, G115, G118, G601, G602) are not run, nor G101,
// whose hard-coded credentials gitleaks finds.
var gosecRules = map[string]string{
	"G102": "low", "G103": "low", "G106": "medium", "G107": "low", "G108": "medium", "G110": "low", "G111": "medium", "G112": "low",
	"G113": "medium", "G114": "low", "G116": "high", "G117": "low", "G119": "medium", "G120": "low", "G121": "medium", "G122": "low",
	"G123": "medium", "G124": "low", "G125": "low",
	"G201": "medium", "G202": "medium", "G203": "medium", "G204": "medium",
	"G301": "low", "G302": "low", "G303": "low", "G304": "low", "G305": "medium", "G306": "low", "G307": "low",
	"G401": "medium", "G402": "medium", "G403": "medium", "G404": "low", "G405": "medium", "G406": "medium", "G407": "medium", "G408": "high",
	"G501": "low", "G502": "low", "G503": "low", "G504": "low", "G505": "low", "G506": "low", "G507": "low",
	"G701": "high", "G702": "high", "G703": "high", "G704": "high", "G705": "medium", "G706": "low", "G707": "medium", "G708": "high",
	"G709": "high", "G710": "medium",
}

// checkGosec verifies the pinned gosec and go command and names them for the
// scan's evidence.
func checkGosec(gosec, gosecSHA, goCommand, goSHA string) (string, error) {
	for _, pin := range [][3]string{{gosec, gosecSHA, "gosec"}, {goCommand, goSHA, "go"}} {
		raw, err := os.ReadFile(pin[0])
		if !filepath.IsAbs(pin[0]) || err != nil || crypt.Digest(raw) != pin[1] {
			return "", errors.New("the policy analyzes Go: supply absolute gosec and go paths matching gosec-sha256 and go-sha256")
		}
	}
	version, err := exec.Command(gosec, "-version").Output()
	if err != nil || !slices.Contains(strings.Split(string(version), "\n"), "Version: "+gosecVersion) {
		return "", errors.New("the policy analyzes Go: supply gosec " + gosecVersion)
	}
	cmd := exec.Command(goCommand, "version")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GOTOOLCHAIN=local", "GOENV=off", "GOTELEMETRY=off"}
	out, err := cmd.Output()
	fields := strings.Fields(string(out))
	if err != nil || len(fields) < 3 || !strings.HasPrefix(fields[2], "go1.") || len(fields[2]) > 32 {
		return "", errors.New("cannot read the go version")
	}
	return "gosec " + gosecVersion + " on go " + strings.TrimPrefix(fields[2], "go"), nil
}

// moduleFile is a module archive member's path below its MODULE@VERSION/
// prefix; module paths may hold slashes, versions do not.
func moduleFile(name string) (string, bool) {
	at := strings.Index(name, "@")
	if at < 0 {
		return "", false
	}
	_, rest, ok := strings.Cut(name[at:], "/")
	return rest, ok && rest != ""
}

// goModuleArchive reports whether an artifact is a Go module archive.
func goModuleArchive(artifactPath string) bool {
	return strings.Contains(artifactPath, "/@v/") && strings.HasSuffix(artifactPath, ".zip")
}

type gosecIssue struct {
	file, rule, line, confidence, cwe, details string
}

// analyzeGo runs the pinned gosec over a Go module archive's source. It
// returns no findings and false when the artifact holds no Go source.
func analyzeGo(ctx context.Context, gosec, goCommand, dir, artifactPath string, content []byte) ([]store.Finding, bool, error) {
	if !goModuleArchive(artifactPath) {
		return nil, false, nil
	}
	work, err := os.MkdirTemp(dir, "go-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(work)
	src, tmp := filepath.Join(work, "src"), filepath.Join(work, "tmp")
	if os.MkdirAll(src, 0700) != nil || os.MkdirAll(tmp, 0700) != nil {
		return nil, false, errors.New("cannot create the code-analysis directory")
	}
	// The module's own files, under MODULE@VERSION/; its vendor directories
	// are not part of what a dependent module builds.
	if _, err := extractSources(content, artifactPath, src, func(name string) bool {
		rest, ok := moduleFile(name)
		return ok && !slices.Contains(strings.Split(rest, "/"), "vendor")
	}); err != nil {
		return nil, false, err
	}
	// The module's root holds its go.mod; module archives hold no nested
	// module, so it is the shallowest.
	roots := []string{}
	filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "go.mod" {
			roots = append(roots, filepath.Dir(p))
		}
		return nil
	})
	slices.SortFunc(roots, func(a, b string) int {
		return strings.Count(a, string(filepath.Separator)) - strings.Count(b, string(filepath.Separator))
	})
	if len(roots) == 0 {
		return nil, false, errors.New("the module archive has no go.mod")
	}
	if len(roots) > 1 && strings.Count(roots[0], string(filepath.Separator)) == strings.Count(roots[1], string(filepath.Separator)) {
		return nil, false, errors.New("the module archive could not be read")
	}
	module := roots[0]
	sources := 0
	filepath.WalkDir(module, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			sources++
		}
		return nil
	})
	if sources == 0 {
		return nil, false, nil
	}
	resolved, err := filepath.EvalSymlinks(goCommand)
	if err != nil {
		return nil, false, err
	}
	goroot := filepath.Dir(filepath.Dir(resolved))
	bases := []string{src}
	if real, err := filepath.EvalSymlinks(src); err == nil && real != src {
		bases = append(bases, real)
	}
	include := slices.Sorted(maps.Keys(gosecRules))
	seen, analyzed := map[string]bool{}, 0
	issues := []gosecIssue{}
	for _, platform := range goAnalysisPlatforms {
		report := filepath.Join(work, "report-"+platform[0]+".json")
		run, cancel := context.WithTimeout(ctx, agentScanTimeout)
		cmd := scannerCommand(run, gosec, []string{dir, goroot, filepath.Dir(goCommand)}, work,
			"-fmt=json", "-nosec", "-no-fail", "-include="+strings.Join(include, ","), "-out", report, "./...")
		cmd.Dir = module
		cmd.Env = []string{"PATH=" + filepath.Dir(goCommand) + ":/usr/bin:/bin", "HOME=" + work, "TMPDIR=" + tmp, "GOOS=" + platform[0], "GOARCH=" + platform[1],
			"CGO_ENABLED=0", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off", "GOTELEMETRY=off", "GOVCS=*:off",
			"GOMODCACHE=" + filepath.Join(tmp, "modcache"), "GOPATH=" + filepath.Join(tmp, "gopath"), "GOCACHE=" + filepath.Join(tmp, "gocache")}
		cmd.Stdout, cmd.Stderr = io.Discard, &boundedOutput{limit: 64 << 10}
		err := cmd.Run()
		timedOut := run.Err() != nil
		cancel()
		switch {
		case timedOut:
			return nil, true, errors.New("gosec exceeded its time limit")
		case err != nil:
			return nil, true, errors.New("gosec failed")
		}
		raw, err := os.ReadFile(report)
		if err != nil || len(raw) > agentOutputLimit {
			return nil, true, errors.New("the gosec report could not be read")
		}
		found, files, err := parseGosec(raw, bases)
		if err != nil {
			return nil, true, err
		}
		analyzed = max(analyzed, files)
		for _, f := range found {
			if key := f.file + "\x00" + f.rule + "\x00" + f.line; !seen[key] {
				seen[key] = true
				issues = append(issues, f)
			}
		}
	}
	if analyzed == 0 {
		return nil, true, errors.New("gosec analyzed none of the module's files")
	}
	findings, err := gosecFindings(issues)
	return findings, true, err
}

// parseGosec reads one gosec report: its issues, with files relative to the
// extraction root, and how many files it analyzed. A Go error other than an
// import the analysis could not resolve fails it.
func parseGosec(raw []byte, bases []string) ([]gosecIssue, int, error) {
	var report struct {
		Errors map[string][]struct {
			Error string `json:"error"`
		} `json:"Golang errors"`
		Issues []struct {
			Confidence string `json:"confidence"`
			CWE        struct {
				ID string `json:"id"`
			} `json:"cwe"`
			RuleID  string `json:"rule_id"`
			Details string `json:"details"`
			File    string `json:"file"`
			Line    string `json:"line"`
		} `json:"Issues"`
		Stats *struct {
			Files int `json:"files"`
		} `json:"Stats"`
	}
	if err := json.Unmarshal(raw, &report); err != nil || report.Stats == nil {
		return nil, 0, errors.New("the gosec report could not be read")
	}
	for _, name := range slices.Sorted(maps.Keys(report.Errors)) {
		for _, e := range report.Errors[name] {
			if !strings.HasPrefix(e.Error, "could not import ") {
				message := e.Error
				for _, base := range bases {
					message = strings.ReplaceAll(message, base+string(filepath.Separator), "")
				}
				return nil, 0, errors.New("gosec could not analyze the module: " + truncate(strings.Join(strings.Fields(message), " "), 200))
			}
		}
	}
	issues := []gosecIssue{}
	for _, i := range report.Issues {
		file := ""
		for _, base := range bases {
			if rel, err := filepath.Rel(base, i.File); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				file = filepath.ToSlash(rel)
				break
			}
		}
		if file == "" {
			return nil, 0, errors.New("the gosec report names a file outside the module")
		}
		line, _, _ := strings.Cut(i.Line, "-")
		if _, err := strconv.Atoi(line); err != nil {
			line = ""
		}
		issues = append(issues, gosecIssue{file: file, rule: i.RuleID, line: line, confidence: strings.ToLower(i.Confidence), cwe: i.CWE.ID, details: i.Details})
	}
	return issues, report.Stats.Files, nil
}

// gosecFindings turns gosec issues into code findings, one per file and rule
// with the first line and a count.
func gosecFindings(issues []gosecIssue) ([]store.Finding, error) {
	type key struct{ file, rule string }
	counts, index := map[key]int{}, map[key]int{}
	findings := []store.Finding{}
	for _, i := range issues {
		severity, ok := gosecRules[i.rule]
		if !ok {
			continue
		}
		k := key{truncate(i.file, 512), i.rule}
		if counts[k]++; counts[k] > 1 {
			if line, _ := strconv.Atoi(i.line); line > 0 {
				if first, _ := strconv.Atoi(findings[index[k]].Version); first == 0 || line < first {
					findings[index[k]].Version = i.line
				}
			}
			continue
		}
		confidence := i.confidence
		if confidence != "high" && confidence != "medium" {
			confidence = "low"
		}
		f := store.Finding{Kind: "code", ID: "CODE:gosec-" + i.rule, Package: k.file, Version: i.line, CVSS: -1, Summary: truncate(i.rule+": "+i.details, 512),
			Severity: severity, Confidence: confidence}
		if i.cwe != "" && i.cwe != "0" {
			f.Aliases = []string{"CWE-" + i.cwe}
		}
		index[k] = len(findings)
		findings = append(findings, f)
		if len(findings) > store.MaxScanFindings {
			return nil, errors.New("too many code-analysis findings")
		}
	}
	for k, n := range counts {
		if n > 1 {
			findings[index[k]].Summary = truncate(findings[index[k]].Summary, 460) + " (" + strconv.Itoa(n) + " occurrences in this file)"
		}
	}
	slices.SortFunc(findings, func(a, b store.Finding) int { return strings.Compare(a.Package+"\x00"+a.ID, b.Package+"\x00"+b.ID) })
	return findings, nil
}
