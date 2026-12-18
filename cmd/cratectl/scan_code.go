// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// Code analysis (ADR 0142): under a policy's analyze_code the agent
// extracts only a package's Python sources (from an sdist, wheel, zip or a
// single .py file) into a private directory, never running or importing
// them, and runs a pinned Bandit, which parses each file's syntax tree.
// "# nosec" markers in the package are ignored, so a publisher cannot
// silence findings in its own content.

const (
	codeFileLimit  = 8 << 20
	codeTotalLimit = 256 << 20
	codeFileCount  = 50000
)

// extractPython writes the .py members of an archive (or a lone .py file)
// under target. It returns how many files it wrote.
func extractPython(content []byte, artifactPath, target string) (int, error) {
	return extractSources(content, artifactPath, target, func(name string) bool { return strings.HasSuffix(name, ".py") })
}

// extractSources writes the members of an archive (or a lone file) that
// keep accepts under target, refusing links, absolute and escaping paths,
// and bounding sizes and counts. It returns how many files it wrote.
func extractSources(content []byte, artifactPath, target string, keep func(string) bool) (int, error) {
	written, total := 0, int64(0)
	write := func(name string, size int64, r io.Reader) error {
		clean := path.Clean(strings.ReplaceAll(name, `\`, "/"))
		if !keep(clean) || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, ":") {
			return nil
		}
		if size > codeFileLimit || total+size > codeTotalLimit || written >= codeFileCount {
			return errors.New("the package exceeds the code-analysis limits")
		}
		out := filepath.Join(target, filepath.FromSlash(clean))
		if err := os.MkdirAll(filepath.Dir(out), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil // a duplicate member; the first is analyzed
		}
		n, err := io.Copy(f, io.LimitReader(r, codeFileLimit+1))
		f.Close()
		if err != nil || n > codeFileLimit {
			return errors.New("the package exceeds the code-analysis limits")
		}
		total += n
		written++
		return nil
	}
	switch {
	case bytes.HasPrefix(content, []byte("PK\x03\x04")):
		r, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			return 0, err
		}
		if len(r.File) > codeFileCount*4 {
			return 0, errors.New("the package exceeds the code-analysis limits")
		}
		for _, f := range r.File {
			if !f.Mode().IsRegular() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return written, err
			}
			err = write(f.Name, int64(f.UncompressedSize64), rc)
			rc.Close()
			if err != nil {
				return written, err
			}
		}
	case bytes.HasPrefix(content, []byte{0x1f, 0x8b}) || strings.HasSuffix(artifactPath, ".tar"):
		var stream io.Reader = bytes.NewReader(content)
		if bytes.HasPrefix(content, []byte{0x1f, 0x8b}) {
			gz, err := gzip.NewReader(stream)
			if err != nil {
				return 0, err
			}
			defer gz.Close()
			stream = io.LimitReader(gz, codeTotalLimit*4)
		}
		tr := tar.NewReader(stream)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return written, err
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if err := write(h.Name, h.Size, tr); err != nil {
				return written, err
			}
		}
	case keep(path.Base(artifactPath)):
		if err := write(path.Base(artifactPath), int64(len(content)), bytes.NewReader(content)); err != nil {
			return written, err
		}
	}
	return written, nil
}

// codeAnalyzers are the pinned analyzers for the languages a policy's code
// analysis covers.
type codeAnalyzers struct {
	languages                   []string
	bandit                      string
	node, eslint                string
	java, spotbugs, findSecBugs string
	gosec, goCommand            string
}

// analyzeCode runs each language's analyzer over a package's sources.
func analyzeCode(ctx context.Context, analyzers codeAnalyzers, dir, artifactPath string, content []byte) ([]store.Finding, error) {
	findings := []store.Finding{}
	for _, language := range analyzers.languages {
		var found []store.Finding
		var err error
		switch language {
		case "python":
			found, _, err = analyzePython(ctx, analyzers.bandit, dir, artifactPath, content)
		case "javascript":
			found, _, err = analyzeJavaScript(ctx, analyzers.node, analyzers.eslint, dir, artifactPath, content)
		case "jvm":
			found, _, err = analyzeJVM(ctx, analyzers.java, analyzers.spotbugs, analyzers.findSecBugs, dir, artifactPath, content)
		case "go":
			found, _, err = analyzeGo(ctx, analyzers.gosec, analyzers.goCommand, dir, artifactPath, content)
		default:
			err = errors.New("no analyzer for " + language)
		}
		if err != nil {
			return nil, err
		}
		findings = append(findings, found...)
	}
	if len(findings) > store.MaxScanFindings {
		return nil, errors.New("too many code-analysis findings")
	}
	return findings, nil
}

// analyzePython runs Bandit over a package's Python sources. It returns no
// findings and false when the package holds no Python source.
func analyzePython(ctx context.Context, bandit, dir, artifactPath string, content []byte) ([]store.Finding, bool, error) {
	work, err := os.MkdirTemp(dir, "code-")
	if err != nil {
		return nil, false, err
	}
	defer os.RemoveAll(work)
	src := filepath.Join(work, "src")
	if os.MkdirAll(src, 0700) != nil || os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil {
		return nil, false, errors.New("cannot create the code-analysis directory")
	}
	n, err := extractPython(content, artifactPath, src)
	if err != nil {
		return nil, false, err
	}
	if n == 0 {
		return nil, false, nil
	}
	report := filepath.Join(work, "report.json")
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := scannerCommand(run, bandit, []string{dir}, work, "--recursive", "--format", "json", "--output", report, "--quiet", "--ignore-nosec", "src")
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1", "PYTHONNOUSERSITE=1", "NO_COLOR=1"}
	stderr := &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = io.Discard, stderr
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case run.Err() != nil:
		return nil, true, errors.New("bandit exceeded its time limit")
	case err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1):
		return nil, true, errors.New("bandit failed")
	}
	raw, err := os.ReadFile(report)
	if err != nil || len(raw) > agentOutputLimit {
		return nil, true, errors.New("the bandit report could not be read")
	}
	findings, err := parseBandit(raw)
	return findings, true, err
}

func parseBandit(raw []byte) ([]store.Finding, error) {
	var report struct {
		Errors []struct {
			Filename string `json:"filename"`
			Reason   string `json:"reason"`
		} `json:"errors"`
		Results []struct {
			TestID     string `json:"test_id"`
			TestName   string `json:"test_name"`
			Severity   string `json:"issue_severity"`
			Confidence string `json:"issue_confidence"`
			CWE        struct {
				ID int `json:"id"`
			} `json:"issue_cwe"`
			Filename string `json:"filename"`
			Line     int    `json:"line_number"`
			Text     string `json:"issue_text"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, errors.New("the bandit report could not be read")
	}
	// A file Bandit could not parse was not analyzed: that is missing
	// evidence, not a clean result.
	if len(report.Errors) > 0 {
		return nil, fmt.Errorf("bandit could not analyze %d files, first %s", len(report.Errors), strings.TrimPrefix(filepath.ToSlash(report.Errors[0].Filename), "src/"))
	}
	findings := []store.Finding{}
	for _, r := range report.Results {
		severity, confidence := strings.ToLower(r.Severity), strings.ToLower(r.Confidence)
		if severity != "low" && severity != "medium" && severity != "high" {
			severity = "low"
		}
		if confidence != "low" && confidence != "medium" && confidence != "high" {
			confidence = "low"
		}
		f := store.Finding{Kind: "code", ID: "CODE:bandit-" + r.TestID, Package: truncate(strings.TrimPrefix(filepath.ToSlash(r.Filename), "src/"), 512), Version: strconv.Itoa(r.Line),
			CVSS: -1, Summary: truncate(r.TestName+": "+r.Text, 512), Severity: severity, Confidence: confidence}
		if r.CWE.ID > 0 {
			f.Aliases = []string{"CWE-" + strconv.Itoa(r.CWE.ID)}
		}
		findings = append(findings, f)
		if len(findings) > store.MaxScanFindings {
			return nil, errors.New("too many code-analysis findings")
		}
	}
	return findings, nil
}
