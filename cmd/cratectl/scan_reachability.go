// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Reachability analysis (ADR 0140): for a Go executable the agent runs a
// pinned govulncheck in binary mode over the snapshot's Go advisories. It
// reads the executable's symbol table and build information; it never runs
// the executable. Each vulnerability is then "called" (a vulnerable
// function is linked and reachable), "imported" (only the vulnerable package
// is linked) or "required" (only its module is).

var goAdvisoryID = regexp.MustCompile(`^GO-[0-9]{4}-[0-9]{4,7}$`)

// goExecutable reports whether content is a Go executable, from its build
// information alone.
func goExecutable(content []byte) bool {
	_, err := buildinfo.Read(bytes.NewReader(content))
	return err == nil
}

// stageGoVulnDB lays the snapshot's Go OSV archive out as a govulncheck
// database (index/db.json, index/modules.json and ID/*.json) under target.
func stageGoVulnDB(archive, target string) error {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer r.Close()
	if len(r.File) > 200000 {
		return errors.New("the Go advisory archive has too many entries")
	}
	type vuln struct {
		ID       string    `json:"id"`
		Modified time.Time `json:"modified"`
		Fixed    string    `json:"fixed,omitempty"`
	}
	modules := map[string][]vuln{}
	latest := time.Time{}
	if err := os.MkdirAll(filepath.Join(target, "ID"), 0700); err != nil || os.MkdirAll(filepath.Join(target, "index"), 0700) != nil {
		return errors.New("cannot create the Go advisory database")
	}
	for _, f := range r.File {
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 4<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 4<<20))
		rc.Close()
		if err != nil {
			return err
		}
		var entry struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
			Affected []struct {
				Package struct {
					Name      string `json:"name"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Ranges []struct {
					Events []struct {
						Fixed string `json:"fixed"`
					} `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
		}
		if json.Unmarshal(raw, &entry) != nil || !goAdvisoryID.MatchString(entry.ID) {
			continue
		}
		id := entry.ID
		if os.WriteFile(filepath.Join(target, "ID", id+".json"), raw, 0600) != nil {
			return errors.New("cannot write the Go advisory database")
		}
		if entry.Modified.After(latest) {
			latest = entry.Modified
		}
		for _, a := range entry.Affected {
			if a.Package.Ecosystem != "Go" || a.Package.Name == "" {
				continue
			}
			v := vuln{ID: id, Modified: entry.Modified}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if e.Fixed != "" {
						v.Fixed = e.Fixed
					}
				}
			}
			modules[a.Package.Name] = append(modules[a.Package.Name], v)
		}
	}
	index := []map[string]any{}
	for path, vulns := range modules {
		index = append(index, map[string]any{"path": path, "vulns": vulns})
	}
	db, _ := json.Marshal(map[string]any{"modified": latest.UTC()})
	mods, _ := json.Marshal(index)
	if os.WriteFile(filepath.Join(target, "index", "db.json"), db, 0600) != nil || os.WriteFile(filepath.Join(target, "index", "modules.json"), mods, 0600) != nil {
		return errors.New("cannot write the Go advisory index")
	}
	return nil
}

type reachability struct {
	Level   string
	Trace   string
	Aliases []string
	Module  string
	Version string
	Summary string
}

var reachRank = map[string]int{"required": 1, "imported": 2, "called": 3}

// analyzeReachability runs govulncheck on one Go executable.
func analyzeReachability(ctx context.Context, govulncheck, db, dir string, content []byte) (map[string]*reachability, error) {
	work, err := os.MkdirTemp(dir, "reach-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	binary := filepath.Join(work, "artifact")
	if os.WriteFile(binary, content, 0400) != nil || os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil {
		return nil, errors.New("cannot stage the executable")
	}
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := scannerCommand(run, govulncheck, []string{dir, db}, work, "-mode", "binary", "-db", "file://"+db, "-format", "json", binary)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "GOFLAGS=-mod=mod"}
	stdout, stderr := &boundedOutput{limit: agentOutputLimit}, &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	switch {
	case run.Err() != nil:
		return nil, errors.New("govulncheck exceeded its time limit")
	case stdout.over:
		return nil, errors.New("govulncheck exceeded its output limit")
	case err != nil:
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		return nil, errors.New("govulncheck failed: " + lines[len(lines)-1])
	}
	return parseGovulncheck(stdout.Bytes())
}

// parseGovulncheck reads govulncheck's JSON message stream, keeping the
// strongest reachability evidence for each advisory.
func parseGovulncheck(raw []byte) (map[string]*reachability, error) {
	out := map[string]*reachability{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		var message struct {
			OSV *struct {
				ID      string   `json:"id"`
				Aliases []string `json:"aliases"`
				Summary string   `json:"summary"`
			} `json:"osv"`
			Finding *struct {
				OSV   string `json:"osv"`
				Trace []struct {
					Module   string `json:"module"`
					Version  string `json:"version"`
					Package  string `json:"package"`
					Function string `json:"function"`
					Receiver string `json:"receiver"`
				} `json:"trace"`
			} `json:"finding"`
		}
		if err := decoder.Decode(&message); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if message.OSV != nil && goAdvisoryID.MatchString(message.OSV.ID) {
			r := out[message.OSV.ID]
			if r == nil {
				r = &reachability{}
				out[message.OSV.ID] = r
			}
			r.Aliases, r.Summary = message.OSV.Aliases, message.OSV.Summary
		}
		if message.Finding == nil || len(message.Finding.Trace) == 0 || !goAdvisoryID.MatchString(message.Finding.OSV) {
			continue
		}
		frame := message.Finding.Trace[0]
		level, trace := "required", frame.Module+"@"+frame.Version
		switch {
		case frame.Function != "":
			level, trace = "called", frame.Package+"."+frame.Function
			if frame.Receiver != "" {
				trace = frame.Package + "." + strings.TrimPrefix(frame.Receiver, "*") + "." + frame.Function
			}
		case frame.Package != "":
			level, trace = "imported", frame.Package
		}
		r := out[message.Finding.OSV]
		if r == nil {
			r = &reachability{}
			out[message.Finding.OSV] = r
		}
		r.Module, r.Version = frame.Module, frame.Version
		if reachRank[level] > reachRank[r.Level] {
			r.Level, r.Trace = level, "govulncheck: "+trace
		}
	}
	for id, r := range out {
		if r.Level == "" {
			delete(out, id)
		}
	}
	return out, nil
}

// annotateReachability records the evidence on matching findings and adds
// findings for advisories the SBOM scan did not report.
func annotateReachability(findings []store.Finding, analysis map[string]*reachability) []store.Finding {
	matched := map[string]bool{}
	for n := range findings {
		f := &findings[n]
		if f.Kind == "secret" {
			continue
		}
		names := append([]string{f.ID}, f.Aliases...)
		for id, r := range analysis {
			hit := false
			for _, name := range names {
				if name == id || containsString(r.Aliases, name) {
					hit = true
				}
			}
			if hit {
				matched[id] = true
				if reachRank[r.Level] > reachRank[f.Reachability] {
					f.Reachability, f.ReachabilityTrace = r.Level, truncate(r.Trace, 512)
				}
			}
		}
	}
	for id, r := range analysis {
		if matched[id] || len(findings) >= store.MaxScanFindings {
			continue
		}
		purl := "pkg:golang/" + r.Module + "@" + r.Version
		findings = append(findings, store.Finding{ID: id, Aliases: r.Aliases, Package: r.Module, Version: strings.TrimPrefix(r.Version, "v"), Ecosystem: "Go", PURL: purl, CVSS: -1,
			Summary: truncate(r.Summary, 512), Reachability: r.Level, ReachabilityTrace: truncate(r.Trace, 512)})
	}
	return findings
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
