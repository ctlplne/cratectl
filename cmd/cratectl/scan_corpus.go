// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// scan-corpus measures the scan adapters against a labeled corpus
// (SEC.CORPUS-FP-FN, ADR 0141): the pinned osv-scanner over the given
// offline databases for vulnerability cases, and the pinned gitleaks for
// secret cases, through the same code the scan agent runs. It reports true
// and false positives and negatives, cases no database covers, the feed's
// freshness and each scanner run's time and peak memory.

type corpusCase struct {
	ID        string   `json:"id"`
	Advisory  string   `json:"advisory"`
	Aliases   []string `json:"aliases"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	PURL      string   `json:"purl"`
	Expect    string   `json:"expect"`
	Source    string   `json:"source"`
}

type secretCase struct {
	ID string `json:"id"`
	// Template is the file content; {{CHARSET:N}} expands to N random
	// characters (dash gives N hyphens) so no credential-shaped literal is
	// stored in the corpus.
	Template string `json:"template"`
	File     string `json:"file"`
	Rule     string `json:"rule"`
	Expect   string `json:"expect"`
	Source   string `json:"source"`
}

type corpusFile struct {
	Version     int          `json:"version"`
	Name        string       `json:"name"`
	LabelSource string       `json:"label_source"`
	Cases       []corpusCase `json:"cases"`
	Secrets     []secretCase `json:"secrets"`
}

type corpusTally struct {
	Cases         int     `json:"cases"`
	TruePositive  int     `json:"true_positive"`
	FalseNegative int     `json:"false_negative"`
	FalsePositive int     `json:"false_positive"`
	TrueNegative  int     `json:"true_negative"`
	Uncovered     int     `json:"uncovered"`
	Failed        int     `json:"failed"`
	Precision     float64 `json:"precision"`
	Recall        float64 `json:"recall"`
	Seconds       float64 `json:"seconds,omitempty"`
	PeakRSSBytes  int64   `json:"peak_rss_bytes,omitempty"`
}

func (t *corpusTally) add(o corpusTally) {
	t.Cases += o.Cases
	t.TruePositive += o.TruePositive
	t.FalseNegative += o.FalseNegative
	t.FalsePositive += o.FalsePositive
	t.TrueNegative += o.TrueNegative
	t.Uncovered += o.Uncovered
	t.Failed += o.Failed
	t.Seconds += o.Seconds
	t.PeakRSSBytes = max(t.PeakRSSBytes, o.PeakRSSBytes)
}

func (t *corpusTally) rates() {
	if t.TruePositive+t.FalsePositive > 0 {
		t.Precision = float64(t.TruePositive) / float64(t.TruePositive+t.FalsePositive)
	}
	if t.TruePositive+t.FalseNegative > 0 {
		t.Recall = float64(t.TruePositive) / float64(t.TruePositive+t.FalseNegative)
	}
}

type corpusOutcome struct {
	ID      string `json:"id"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

type archiveFreshness struct {
	SHA256       string    `json:"sha256"`
	Entries      int       `json:"entries"`
	NewestChange time.Time `json:"newest_modified"`
	AgeHours     float64   `json:"age_hours"`
}

// normalizePackage folds the spellings scanners and advisories use for one
// package name.
func normalizePackage(ecosystem, name string) string {
	name = strings.ToLower(name)
	if ecosystem == "PyPI" {
		name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	}
	return name
}

// corpusVersion folds a version's spellings: a leading v, and the go prefix
// syft gives the Go standard library's version, which the agent scans
// without (normalizeGoStdlib).
func corpusVersion(ecosystem, name, version string) string {
	version = strings.TrimPrefix(version, "v")
	if ecosystem == "Go" && name == "stdlib" {
		version = strings.TrimPrefix(version, "go")
	}
	return version
}

// scoreVulnerabilities labels each case against the scanner's findings.
func scoreVulnerabilities(cases []corpusCase, findings []store.Finding) (corpusTally, []corpusOutcome) {
	var tally corpusTally
	outcomes := []corpusOutcome{}
	for _, c := range cases {
		names := append([]string{c.Advisory}, c.Aliases...)
		found := false
		for _, f := range findings {
			if normalizePackage(c.Ecosystem, f.Package) != normalizePackage(c.Ecosystem, c.Package) ||
				corpusVersion(c.Ecosystem, c.Package, f.Version) != corpusVersion(c.Ecosystem, c.Package, c.Version) {
				continue
			}
			for _, n := range append([]string{f.ID}, f.Aliases...) {
				if containsString(names, n) {
					found = true
				}
			}
		}
		tally.Cases++
		switch {
		case c.Expect == "present" && found:
			tally.TruePositive++
		case c.Expect == "present":
			tally.FalseNegative++
			outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "false_negative", Detail: c.PURL})
		case found:
			tally.FalsePositive++
			outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "false_positive", Detail: c.PURL})
		default:
			tally.TrueNegative++
		}
	}
	return tally, outcomes
}

var templateField = regexp.MustCompile(`\{\{(base62|upper32|digits|hex|lower|dash):([0-9]{1,3})\}\}`)

func expandTemplate(template string) string {
	sets := map[string]string{"base62": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "upper32": "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
		"digits": "0123456789", "hex": "0123456789abcdef", "lower": "abcdefghijklmnopqrstuvwxyz", "dash": "-"}
	return templateField.ReplaceAllStringFunc(template, func(field string) string {
		m := templateField.FindStringSubmatch(field)
		var n int
		fmt.Sscan(m[2], &n)
		out := make([]byte, n)
		for i := range out {
			out[i] = sets[m[1]][rand.IntN(len(sets[m[1]]))]
		}
		return string(out)
	})
}

func archiveAge(path string, now time.Time) (archiveFreshness, error) {
	var out archiveFreshness
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	out.SHA256 = crypt.Digest(raw)
	r, err := zip.OpenReader(path)
	if err != nil {
		return out, err
	}
	defer r.Close()
	if len(r.File) > 2000000 {
		return out, errors.New("too many advisories")
	}
	for _, f := range r.File {
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > 8<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return out, err
		}
		var entry struct {
			Modified time.Time `json:"modified"`
		}
		err = json.NewDecoder(io.LimitReader(rc, 8<<20)).Decode(&entry)
		rc.Close()
		if err == nil {
			out.Entries++
			if entry.Modified.After(out.NewestChange) {
				out.NewestChange = entry.Modified
			}
		}
	}
	out.AgeHours = now.Sub(out.NewestChange).Hours()
	return out, nil
}

func runScanCorpus(args []string, out io.Writer) error {
	f := flag.NewFlagSet("scan-corpus", flag.ContinueOnError)
	corpusPath := f.String("corpus", "", "labeled corpus JSON")
	db := f.String("osv-db", "", "directory holding osv-scalibr/ECOSYSTEM/all.zip offline databases")
	scanner := f.String("osv-scanner", "", "absolute path of the pinned osv-scanner binary")
	scannerSHA := f.String("osv-scanner-sha256", "", "SHA-256 the osv-scanner binary must match")
	gitleaks := f.String("gitleaks", "", "absolute path of the pinned gitleaks binary, for secret cases")
	gitleaksSHA := f.String("gitleaks-sha256", "", "SHA-256 the gitleaks binary must match")
	if err := f.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*corpusPath)
	var corpus corpusFile
	if err != nil || len(raw) > 64<<20 || json.Unmarshal(raw, &corpus) != nil || corpus.Version != 1 || len(corpus.Cases)+len(corpus.Secrets) == 0 || len(corpus.Cases)+len(corpus.Secrets) > 100000 {
		return errors.New("supply a readable version 1 corpus with at most 100000 cases")
	}
	for _, c := range corpus.Cases {
		if c.Expect != "present" && c.Expect != "absent" || c.Advisory == "" || c.Package == "" || c.Version == "" || !strings.HasPrefix(c.PURL, "pkg:") {
			return fmt.Errorf("case %q needs advisory, package, version, purl and expect present or absent", c.ID)
		}
	}
	binary, err := os.ReadFile(*scanner)
	if len(corpus.Cases) > 0 && (!filepath.IsAbs(*scanner) || err != nil || crypt.Digest(binary) != *scannerSHA || !filepath.IsAbs(*db)) {
		return errors.New("vulnerability cases need an absolute osv-db and an osv-scanner matching osv-scanner-sha256")
	}
	if len(corpus.Secrets) > 0 {
		raw, err := os.ReadFile(*gitleaks)
		if !filepath.IsAbs(*gitleaks) || err != nil || crypt.Digest(raw) != *gitleaksSHA {
			return errors.New("secret cases need a gitleaks matching gitleaks-sha256")
		}
	}
	dir, err := os.MkdirTemp("", "cratectl-scan-corpus-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx := context.Background()
	now := time.Now().UTC()
	report := map[string]any{"corpus": corpus.Name, "label_source": corpus.LabelSource, "corpus_sha256": crypt.Digest(raw), "measured_at": now}
	outcomes := []corpusOutcome{}

	byEcosystem := map[string][]corpusCase{}
	for _, c := range corpus.Cases {
		byEcosystem[c.Ecosystem] = append(byEcosystem[c.Ecosystem], c)
	}
	ecosystems := make([]string, 0, len(byEcosystem))
	for e := range byEcosystem {
		ecosystems = append(ecosystems, e)
	}
	sort.Strings(ecosystems)
	total := corpusTally{}
	perEcosystem := map[string]corpusTally{}
	freshness := map[string]archiveFreshness{}
	for _, ecosystem := range ecosystems {
		cases := byEcosystem[ecosystem]
		archive := filepath.Join(*db, "osv-scalibr", ecosystem, "all.zip")
		age, err := archiveAge(archive, now)
		if err != nil || strings.ContainsAny(ecosystem, `/\`) {
			tally := corpusTally{Cases: len(cases), Uncovered: len(cases)}
			for _, c := range cases {
				outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "uncovered", Detail: "no offline database for " + ecosystem})
			}
			perEcosystem[ecosystem] = tally
			total.add(tally)
			continue
		}
		freshness[ecosystem] = age
		components := []map[string]string{}
		seen := map[string]bool{}
		for _, c := range cases {
			if !seen[c.PURL] {
				seen[c.PURL] = true
				components = append(components, map[string]string{"type": "library", "name": c.Package, "version": c.Version, "purl": c.PURL})
			}
		}
		sbom, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components})
		started := time.Now()
		findings, status, message, state := runOSVScanner(ctx, *scanner, dir, *db, "cyclonedx", sbom)
		var tally corpusTally
		if status != "complete" {
			tally = corpusTally{Cases: len(cases), Failed: len(cases)}
			for _, c := range cases {
				outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "failed", Detail: message})
			}
		} else {
			var found []corpusOutcome
			tally, found = scoreVulnerabilities(cases, findings)
			outcomes = append(outcomes, found...)
		}
		tally.Seconds = time.Since(started).Seconds()
		tally.PeakRSSBytes = peakRSS(state)
		tally.rates()
		perEcosystem[ecosystem] = tally
		total.add(tally)
	}
	total.rates()
	report["vulnerabilities"] = map[string]any{"total": total, "by_ecosystem": perEcosystem, "feed": freshness}

	if len(corpus.Secrets) > 0 {
		var tally corpusTally
		started := time.Now()
		for _, c := range corpus.Secrets {
			content := expandTemplate(c.Template)
			findings, status, message := scanSecrets(ctx, *gitleaks, dir, "corpus/"+filepath.Base(c.File), []byte(content))
			tally.Cases++
			found := false
			for _, f := range findings {
				if f.ID == "SECRET:"+c.Rule || (c.Rule == "" && f.Kind == "secret") {
					found = true
				}
			}
			switch {
			case status != "complete":
				tally.Failed++
				outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "failed", Detail: message})
			case c.Expect == "present" && found:
				tally.TruePositive++
			case c.Expect == "present":
				tally.FalseNegative++
				outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "false_negative", Detail: c.Rule})
			case len(findings) > 0:
				tally.FalsePositive++
				outcomes = append(outcomes, corpusOutcome{ID: c.ID, Outcome: "false_positive", Detail: findings[0].ID})
			default:
				tally.TrueNegative++
			}
		}
		tally.Seconds = time.Since(started).Seconds()
		tally.rates()
		report["secrets"] = tally
	}
	report["outcomes"] = outcomes
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", " ")
	return encoder.Encode(report)
}
