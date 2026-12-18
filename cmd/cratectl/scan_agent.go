// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// The scan agent is the out-of-process scanner adapter. It runs outside the
// registry, on any host, with a scanner credential named in the
// repository's vulnerability policy. For each pending scan it fetches only
// the SBOM and the snapshot's verified database archives, runs a pinned
// osv-scanner in a private temporary directory with an empty environment,
// offline flags and time and output limits, and reports the result. Package
// bytes are fetched only for the secret scanner, reachability and code
// analysis, and are never run.
const (
	agentScanTimeout  = 2 * time.Minute
	agentOutputLimit  = 32 << 20
	agentArchiveLimit = 4 << 30
	agentContentLimit = 1 << 30
	agentIsolation    = "scan agent outside the registry; separate scanner process; offline flags; empty environment; private temporary directory holding only the SBOM and verified archives; 2-minute and 32 MiB output limits"
)

type agentClient struct {
	client *http.Client
	base   string
	token  string
}

func (a agentClient) do(ctx context.Context, method, path string, body []byte, limit int64) ([]byte, int, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, reader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "scan-agent-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	}
	response, err := a.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, response.StatusCode, errors.New("response exceeds its limit")
	}
	return raw, response.StatusCode, nil
}

func runScanAgent(args []string, out io.Writer) error {
	f := flag.NewFlagSet("scan-agent", flag.ContinueOnError)
	configuration := f.String("config", "", "owner-private cratectl client JSON for a scanner credential")
	repository := f.String("repository", "", "repository whose pending scans to process")
	scanner := f.String("osv-scanner", "", "absolute path of the pinned osv-scanner binary")
	scannerSHA := f.String("osv-scanner-sha256", "", "SHA-256 the osv-scanner binary must match")
	gitleaks := f.String("gitleaks", "", "absolute path of the pinned gitleaks binary, required when the policy denies secrets")
	gitleaksSHA := f.String("gitleaks-sha256", "", "SHA-256 the gitleaks binary must match")
	govulncheck := f.String("govulncheck", "", "absolute path of the pinned govulncheck binary, required when the policy analyzes reachability")
	govulncheckSHA := f.String("govulncheck-sha256", "", "SHA-256 the govulncheck binary must match")
	bandit := f.String("bandit", "", "absolute path of the pinned bandit launcher, required when the policy analyzes code")
	banditSHA := f.String("bandit-sha256", "", "SHA-256 the bandit launcher must match")
	node := f.String("node", "", "absolute path of the pinned node binary, required when the policy analyzes JavaScript")
	nodeSHA := f.String("node-sha256", "", "SHA-256 the node binary must match")
	eslint := f.String("eslint", "", "absolute path of the directory npm ci --ignore-scripts installed from the manifest cratectl eslint-manifest writes")
	java := f.String("java", "", "absolute path of the pinned java launcher, required when the policy analyzes JVM bytecode")
	javaSHA := f.String("java-sha256", "", "SHA-256 the java launcher must match")
	spotbugs := f.String("spotbugs", "", "absolute directory of the SpotBugs "+spotbugsVersion+" release")
	findSecBugs := f.String("findsecbugs", "", "absolute path of the find-sec-bugs "+findSecBugsVersion+" plugin jar")
	gosec := f.String("gosec", "", "absolute path of the pinned gosec "+gosecVersion+", required when the policy analyzes Go")
	gosecSHA := f.String("gosec-sha256", "", "SHA-256 the gosec binary must match")
	goCommand := f.String("go", "", "absolute path of the pinned go command gosec loads packages with")
	goSHA := f.String("go-sha256", "", "SHA-256 the go command must match")
	syft := f.String("syft", "", "absolute path of the pinned syft binary, required when the policy generates SBOMs")
	sandbox := f.String("sandbox", "auto", "confine analyzers with Landlock: auto (where Linux offers it), required or off")
	syftSHA := f.String("syft-sha256", "", "SHA-256 the syft binary must match")
	timeout := f.Duration("timeout", 30*time.Minute, "total time for one pass, at most 24h")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *configuration == "" || !store.Name.MatchString(*repository) || !filepath.IsAbs(*scanner) || *timeout <= 0 || *timeout > 24*time.Hour {
		return errors.New("supply config, repository and an absolute osv-scanner path with its osv-scanner-sha256")
	}
	policy, sandboxIsolation, err := newSandboxPolicy(*sandbox)
	if err != nil {
		return err
	}
	agentSandbox = policy
	binary, err := os.ReadFile(*scanner)
	if err != nil || crypt.Digest(binary) != *scannerSHA {
		return errors.New("the osv-scanner binary does not match osv-scanner-sha256")
	}
	version, err := exec.Command(*scanner, "--version").Output()
	if err != nil {
		return errors.New("cannot read the scanner version")
	}
	scannerName := "osv-scanner " + strings.TrimPrefix(strings.SplitN(strings.TrimSpace(string(version)), "\n", 2)[0], "osv-scanner version: ")
	agent, closeAgent, err := openAgentClient(*configuration)
	if err != nil {
		return err
	}
	defer closeAgent()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	raw, status, err := agent.do(ctx, "GET", "/api/v1/repositories/"+*repository+"/scans/queue", nil, 16<<20)
	if err != nil || status != 200 {
		return fmt.Errorf("cannot read the scan queue (HTTP %d); check that this credential is a scanner actor in the repository's policy", status)
	}
	var queue store.ScanQueue
	if err := json.Unmarshal(raw, &queue); err != nil {
		return errors.New("unreadable scan queue")
	}
	if queue.ScanSecrets {
		raw, err := os.ReadFile(*gitleaks)
		if !filepath.IsAbs(*gitleaks) || err != nil || crypt.Digest(raw) != *gitleaksSHA {
			return errors.New("the policy denies secrets: supply an absolute gitleaks path matching gitleaks-sha256")
		}
	}
	if queue.AnalyzeReachability {
		raw, err := os.ReadFile(*govulncheck)
		if !filepath.IsAbs(*govulncheck) || err != nil || crypt.Digest(raw) != *govulncheckSHA {
			return errors.New("the policy analyzes reachability: supply an absolute govulncheck path matching govulncheck-sha256")
		}
		// The version comes from the binary's build information; running
		// govulncheck -version would contact the public database.
		info, err := buildinfo.Read(bytes.NewReader(raw))
		if err != nil || info.Main.Path != "golang.org/x/vuln" {
			return errors.New("the govulncheck binary carries no golang.org/x/vuln build information")
		}
		scannerName += " + govulncheck " + info.Main.Version
	}
	analyzers := codeAnalyzers{languages: queue.CodeLanguages, bandit: *bandit, node: *node, eslint: *eslint, java: *java, spotbugs: *spotbugs, findSecBugs: *findSecBugs, gosec: *gosec, goCommand: *goCommand}
	if queue.AnalyzeCode && len(analyzers.languages) == 0 {
		analyzers.languages = []string{"python"}
	}
	for _, language := range analyzers.languages {
		switch language {
		case "python":
			raw, err := os.ReadFile(*bandit)
			if !filepath.IsAbs(*bandit) || err != nil || crypt.Digest(raw) != *banditSHA {
				return errors.New("the policy analyzes code: supply an absolute bandit path matching bandit-sha256")
			}
			version, err := exec.Command(*bandit, "--version").Output()
			if err != nil || !strings.HasPrefix(string(version), "bandit ") {
				return errors.New("cannot read the bandit version")
			}
			scannerName += " + " + strings.SplitN(strings.TrimSpace(string(version)), "\n", 2)[0]
		case "javascript":
			name, err := checkESLint(*node, *nodeSHA, *eslint)
			if err != nil {
				return err
			}
			scannerName += " + " + name
		case "jvm":
			name, err := checkSpotBugs(*java, *javaSHA, *spotbugs, *findSecBugs)
			if err != nil {
				return err
			}
			scannerName += " + " + name
		case "go":
			name, err := checkGosec(*gosec, *gosecSHA, *goCommand, *goSHA)
			if err != nil {
				return err
			}
			scannerName += " + " + name
		default:
			return fmt.Errorf("the policy analyzes %s code, which this agent cannot", language)
		}
	}
	if queue.GenerateSBOMs {
		raw, err := os.ReadFile(*syft)
		if !filepath.IsAbs(*syft) || err != nil || crypt.Digest(raw) != *syftSHA {
			return errors.New("the policy generates SBOMs: supply an absolute syft path matching syft-sha256")
		}
		cmd := exec.Command(*syft, "version")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "SYFT_CHECK_FOR_APP_UPDATE=false"}
		out, err := cmd.Output()
		version := ""
		for line := range strings.SplitSeq(string(out), "\n") {
			if v, ok := strings.CutPrefix(line, "Version:"); ok {
				version = strings.TrimSpace(v)
			}
		}
		if err != nil || version == "" {
			return errors.New("cannot read the syft version")
		}
		scannerName += " + syft " + version
	}
	dir, err := os.MkdirTemp("", "cratectl-scan-agent-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// Stage the snapshot's archives once, verifying each digest.
	for ecosystem, archive := range queue.Snapshot.Archives {
		if strings.ContainsAny(ecosystem, `/\`) || ecosystem == "." || ecosystem == ".." {
			return errors.New("refusing an unsafe ecosystem name")
		}
		data, status, err := agent.do(ctx, "GET", "/r/"+queue.Snapshot.Repository+"/"+archive.Path, nil, agentArchiveLimit)
		if err != nil || status != 200 || crypt.Digest(data) != archive.SHA256 {
			return fmt.Errorf("intelligence archive for %s is unavailable or does not match the snapshot", ecosystem)
		}
		target := filepath.Join(dir, "db", "osv-scalibr", ecosystem)
		if err := os.MkdirAll(target, 0700); err != nil || os.WriteFile(filepath.Join(target, "all.zip"), data, 0600) != nil {
			return errors.New("cannot stage the intelligence archive")
		}
	}
	type outcome struct {
		Path     string `json:"path"`
		Status   string `json:"status"`
		Decision string `json:"decision,omitempty"`
		Findings int    `json:"findings"`
		Error    string `json:"error,omitempty"`
	}
	outcomes := []outcome{}
	for _, item := range queue.Items {
		result := store.ScanResult{Path: item.Path, ArtifactDigest: item.ArtifactDigest, SnapshotVersion: queue.Snapshot.Version, Scanner: scannerName, Isolation: agentIsolation + sandboxIsolation, Status: "failed", Findings: []store.Finding{}}
		var content []byte
		readContent := func() bool {
			if content != nil {
				return true
			}
			data, status, err := agent.do(ctx, "GET", "/api/v1/repositories/"+*repository+"/scans/content?"+url.Values{"path": {item.Path}}.Encode(), nil, agentContentLimit)
			if err != nil || status != 200 || crypt.Digest(data) != item.ArtifactDigest {
				return false
			}
			content = data
			return true
		}
		switch {
		case item.SBOMFormat != "":
			q := url.Values{"path": {item.Path}, "format": {item.SBOMFormat}, "document": {"1"}}
			sbom, status, err := agent.do(ctx, "GET", "/api/v1/repositories/"+*repository+"/sbom?"+q.Encode(), nil, store.MaxSBOMBytes)
			if err != nil || status != 200 {
				result.Error = "the SBOM could not be read"
			} else {
				result.Findings, result.Status, result.Error = scanSBOM(ctx, *scanner, dir, item.SBOMFormat, sbom)
			}
		case !queue.GenerateSBOMs:
			result.Error = "no SBOM is attached to these bytes"
		case !readContent():
			result.Error = "the package bytes could not be read or do not match the artifact digest"
		default:
			// Generate an SBOM from the bytes, attach it, then scan it.
			cdx, spdx, message := generateSBOM(ctx, *syft, dir, item.Path, item.ArtifactDigest, content)
			if message != "" {
				result.Error = message
				break
			}
			attached := true
			for _, document := range [][]byte{cdx, spdx} {
				_, status, err := agent.do(ctx, "PUT", "/api/v1/repositories/"+*repository+"/sbom?"+url.Values{"path": {item.Path}}.Encode(), document, 1<<20)
				if err != nil || status != 201 {
					result.Error, attached = fmt.Sprintf("the generated SBOM could not be attached (HTTP %d)", status), false
					break
				}
			}
			if attached {
				result.Findings, result.Status, result.Error = scanSBOM(ctx, *scanner, dir, "cyclonedx", cdx)
			}
		}
		if (queue.ScanSecrets || queue.AnalyzeReachability || queue.AnalyzeCode) && result.Status == "complete" && !readContent() {
			result.Status, result.Error = "failed", "the package bytes could not be read or do not match the artifact digest"
		}
		if queue.AnalyzeReachability && content != nil && goExecutable(content) {
			db := filepath.Join(dir, "govulndb")
			if _, err := os.Stat(db); err != nil {
				if _, ok := queue.Snapshot.Archives["Go"]; !ok {
					result.Status, result.Error = "failed", "reachability analysis needs the snapshot's Go advisories"
				} else if err := stageGoVulnDB(filepath.Join(dir, "db", "osv-scalibr", "Go", "all.zip"), db); err != nil {
					os.RemoveAll(db)
					result.Status, result.Error = "failed", "cannot stage the Go advisories for reachability analysis"
				}
			}
			if result.Status == "complete" {
				analysis, err := analyzeReachability(ctx, *govulncheck, db, dir, content)
				if err != nil {
					result.Status, result.Error = "failed", "reachability analysis failed: "+err.Error()
				} else {
					result.Findings = annotateReachability(result.Findings, analysis)
				}
			}
		}
		if queue.AnalyzeCode && content != nil && result.Status == "complete" {
			code, err := analyzeCode(ctx, analyzers, dir, item.Path, content)
			if err != nil {
				result.Status, result.Error = "failed", "code analysis failed: "+err.Error()
			} else {
				result.Findings = append(result.Findings, code...)
			}
		}
		if queue.ScanSecrets && result.Status == "complete" {
			secrets, status, message := scanSecrets(ctx, *gitleaks, dir, item.Path, content)
			result.Findings = append(result.Findings, secrets...)
			if status != "complete" {
				result.Status, result.Error = status, message
			}
		}
		body, _ := json.Marshal(result)
		raw, status, err := agent.do(ctx, "POST", "/api/v1/repositories/"+*repository+"/scans/results", body, 16<<20)
		o := outcome{Path: item.Path, Status: result.Status, Findings: len(result.Findings), Error: result.Error}
		var scan store.Scan
		if err != nil || status != 201 || json.Unmarshal(raw, &scan) != nil {
			o.Error = strings.TrimSpace(fmt.Sprintf("result not recorded (HTTP %d) %s", status, o.Error))
		} else {
			o.Decision = scan.Decision
		}
		outcomes = append(outcomes, o)
	}
	return json.NewEncoder(out).Encode(map[string]any{"repository": *repository, "scanner": scannerName, "snapshot_version": queue.Snapshot.Version, "scans": outcomes})
}

type boundedOutput struct {
	bytes.Buffer
	limit int
	over  bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.limit {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// scanSBOM runs the scanner on one SBOM against the staged databases.
func scanSBOM(ctx context.Context, scanner, dir, format string, sbom []byte) ([]store.Finding, string, string) {
	findings, status, message, _ := runOSVScanner(ctx, scanner, dir, filepath.Join(dir, "db"), format, sbom)
	return findings, status, message
}

// runOSVScanner runs the pinned osv-scanner offline on one SBOM with the
// databases in db (osv-scalibr/ECOSYSTEM/all.zip), returning the process's
// resource use as well.
func runOSVScanner(ctx context.Context, scanner, dir, db, format string, sbom []byte) ([]store.Finding, string, string, *os.ProcessState) {
	work, err := os.MkdirTemp(dir, "scan-")
	if err != nil {
		return nil, "failed", "cannot create the scan directory", nil
	}
	defer os.RemoveAll(work)
	name := "bom.cdx.json"
	if format == "spdx" {
		name = "bom.spdx.json"
	}
	input := filepath.Join(work, name)
	if os.WriteFile(input, normalizeGoStdlib(sbom), 0600) != nil || os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil {
		return nil, "failed", "cannot stage the SBOM", nil
	}
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := confinedCommand(run, []string{"/"}, scanner, []string{dir, db}, work, "scan", "source", "--offline", "--offline-vulnerabilities", "--format", "json", "--lockfile", input)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=" + db, "NO_COLOR=1"}
	stdout, stderr := &boundedOutput{limit: agentOutputLimit}, &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case run.Err() != nil:
		return nil, "failed", "the scanner exceeded its time limit", cmd.ProcessState
	case stdout.over:
		return nil, "failed", "the scanner exceeded its output limit", cmd.ProcessState
	case err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1):
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		return nil, "failed", "the scanner failed: " + lines[len(lines)-1], cmd.ProcessState
	}
	findings, err := parseOSVOutput(stdout.Bytes())
	if err != nil {
		return nil, "failed", "the scanner output could not be read", cmd.ProcessState
	}
	return findings, "complete", "", cmd.ProcessState
}

// normalizeGoStdlib rewrites the Go standard library's version, which syft
// records as go1.27.5 beside the purl pkg:golang/stdlib@1.27.5, to the
// purl's. osv-scanner reads the version, and the Go vulnerability database's
// ranges for stdlib carry no go prefix, so an unparsable go1.27.5 matched
// every standard-library advisory ever published. CycloneDX components,
// nested or not, and SPDX packages are rewritten; anything else, or a
// document that cannot be read, is scanned as it is.
func normalizeGoStdlib(sbom []byte) []byte {
	var document map[string]any
	if json.Unmarshal(sbom, &document) != nil {
		return sbom
	}
	changed := false
	fix := func(item map[string]any, versionKey string, purls []string) {
		version, _ := item[versionKey].(string)
		for _, purl := range purls {
			stated, ok := strings.CutPrefix(purl, "pkg:golang/stdlib@")
			if n := strings.IndexAny(stated, "?#"); n >= 0 {
				stated = stated[:n]
			}
			if ok && stated != "" && version == "go"+stated {
				item[versionKey], changed = stated, true
				return
			}
		}
	}
	var components func(list any, depth int)
	components = func(list any, depth int) {
		items, _ := list.([]any)
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok || depth > 16 {
				continue
			}
			purl, _ := item["purl"].(string)
			fix(item, "version", []string{purl})
			components(item["components"], depth+1)
		}
	}
	components(document["components"], 0)
	packages, _ := document["packages"].([]any)
	for _, raw := range packages {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		purls := []string{}
		references, _ := item["externalRefs"].([]any)
		for _, ref := range references {
			if r, ok := ref.(map[string]any); ok && r["referenceType"] == "purl" {
				if locator, ok := r["referenceLocator"].(string); ok {
					purls = append(purls, locator)
				}
			}
		}
		fix(item, "versionInfo", purls)
	}
	if !changed {
		return sbom
	}
	out, err := json.Marshal(document)
	if err != nil {
		return sbom
	}
	return out
}

func parseOSVOutput(raw []byte) ([]store.Finding, error) {
	var out struct {
		Results []struct {
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
					PURL      string `json:"purl"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID      string `json:"id"`
					Summary string `json:"summary"`
				} `json:"vulnerabilities"`
				Groups []struct {
					IDs         []string `json:"ids"`
					Aliases     []string `json:"aliases"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	findings := []store.Finding{}
	for _, result := range out.Results {
		for _, p := range result.Packages {
			summaries := map[string]string{}
			for _, v := range p.Vulnerabilities {
				summaries[v.ID] = v.Summary
			}
			for _, g := range p.Groups {
				if len(g.IDs) == 0 {
					continue
				}
				cvss := -1.0
				if score, err := strconv.ParseFloat(g.MaxSeverity, 64); err == nil && score >= 0 && score <= 10 {
					cvss = score
				}
				aliases := []string{}
				for _, a := range append(g.IDs[1:], g.Aliases...) {
					if a != g.IDs[0] {
						aliases = append(aliases, a)
					}
				}
				purl := p.Package.PURL
				if n := strings.IndexAny(purl, "?#"); n >= 0 {
					purl = purl[:n]
				}
				findings = append(findings, store.Finding{ID: g.IDs[0], Aliases: aliases, Package: p.Package.Name, Version: p.Package.Version, Ecosystem: p.Package.Ecosystem, PURL: purl, CVSS: cvss, Summary: summaries[g.IDs[0]]})
				if len(findings) > store.MaxScanFindings {
					return nil, errors.New("too many findings")
				}
			}
		}
	}
	return findings, nil
}

// scanSecrets runs gitleaks over one package's bytes, traversing nested
// archives, with redaction. Findings name the rule, the file within the
// package and the line, never the secret.
func scanSecrets(ctx context.Context, gitleaks, dir, artifactPath string, content []byte) ([]store.Finding, string, string) {
	work, err := os.MkdirTemp(dir, "secrets-")
	if err != nil {
		return nil, "failed", "cannot create the secret scan directory"
	}
	defer os.RemoveAll(work)
	name := filepath.Base(artifactPath)
	switch {
	case bytes.HasPrefix(content, []byte{0x1f, 0x8b}):
		name = strings.TrimSuffix(strings.TrimSuffix(name, ".tgz"), ".tar.gz") + ".tar.gz"
	case bytes.HasPrefix(content, []byte("PK\x03\x04")):
		name = strings.TrimSuffix(name, filepath.Ext(name)) + ".zip"
	}
	input := filepath.Join(work, "input")
	report := filepath.Join(work, "report.json")
	if os.MkdirAll(input, 0700) != nil || os.WriteFile(filepath.Join(input, name), content, 0600) != nil || os.MkdirAll(filepath.Join(work, "tmp"), 0700) != nil {
		return nil, "failed", "cannot stage the package bytes"
	}
	run, cancel := context.WithTimeout(ctx, agentScanTimeout)
	defer cancel()
	cmd := scannerCommand(run, gitleaks, []string{dir}, work, "dir", "--no-banner", "--max-archive-depth", "4", "--redact", "--report-format", "json", "--report-path", report, "--exit-code", "0", "--log-level", "error", input)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + filepath.Join(work, "tmp"), "PATH=/usr/bin:/bin", "NO_COLOR=1"}
	stderr := &boundedOutput{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = io.Discard, stderr
	if err := cmd.Run(); err != nil {
		if run.Err() != nil {
			return nil, "failed", "the secret scanner exceeded its time limit"
		}
		return nil, "failed", "the secret scanner failed"
	}
	raw, err := os.ReadFile(report)
	if err != nil || len(raw) > agentOutputLimit {
		return nil, "failed", "the secret scanner report could not be read"
	}
	var leaks []struct {
		RuleID    string `json:"RuleID"`
		File      string `json:"File"`
		StartLine int    `json:"StartLine"`
	}
	if err := json.Unmarshal(raw, &leaks); err != nil {
		return nil, "failed", "the secret scanner report could not be read"
	}
	findings := []store.Finding{}
	for _, leak := range leaks {
		file := strings.TrimPrefix(strings.TrimPrefix(leak.File, input), string(filepath.Separator))
		if _, inner, ok := strings.Cut(file, "!"); ok {
			file = inner
		}
		findings = append(findings, store.Finding{Kind: "secret", ID: "SECRET:" + leak.RuleID, Package: file, Version: strconv.Itoa(leak.StartLine), CVSS: -1})
		if len(findings) > store.MaxScanFindings {
			return nil, "failed", "too many secret findings"
		}
	}
	return findings, "complete", ""
}

// openAgentClient builds a client for the cratectl API from a client config:
// HTTPS with an optional private CA, or HTTP to a literal loopback address.
func openAgentClient(configuration string) (agentClient, func(), error) {
	var c configfile.Client
	if err := configfile.Read(configuration, &c); err != nil {
		return agentClient{}, nil, err
	}
	u, err := url.Parse(c.URL)
	if err != nil || c.Version != 1 || c.TokenFile == "" || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return agentClient{}, nil, errors.New("client config requires version 1, token_file and an HTTPS authority without credentials")
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			return agentClient{}, nil, errors.New("HTTP is restricted to a literal loopback address")
		}
	}
	token, err := configfile.ReadBytes(c.TokenFile, 257, true)
	if err != nil {
		return agentClient{}, nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if c.CAFile != "" {
		pem, err := configfile.ReadBytes(c.CAFile, 1<<20, false)
		if err != nil {
			return agentClient{}, nil, err
		}
		if transport.TLSClientConfig, err = crypt.TLSWithCA(pem); err != nil {
			return agentClient{}, nil, err
		}
	}
	return agentClient{client: &http.Client{Transport: transport, Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: strings.TrimRight(c.URL, "/"), token: strings.TrimSpace(string(token))}, transport.CloseIdleConnections, nil
}
