//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func govulncheckTool(t *testing.T) string {
	t.Helper()
	root, _ := filepath.Abs("../..")
	local := filepath.Join(root, ".cache/cratectl-govulncheck-1.11.0/govulncheck")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock govulncheck 1.11.0 is required at", local, err)
	}
	return local
}

// GO-2022-1059 as the Go vulnerability database publishes it, with the
// NVD CVSS 3.1 vector for its CVE alias (7.5) added as the feed's score.
const reachabilityAdvisory = `{"schema_version":"1.3.1","id":"GO-2022-1059","modified":"2024-05-20T16:03:47Z","published":"2022-10-11T18:16:24Z","aliases":["CVE-2022-32149","GHSA-69ch-w2m2-3vjp"],"summary":"Denial of service via crafted Accept-Language header in golang.org/x/text/language","affected":[{"package":{"name":"golang.org/x/text","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.3.8"}]}],"ecosystem_specific":{"imports":[{"path":"golang.org/x/text/language","symbols":["MatchStrings","ParseAcceptLanguage"]}]}}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}`

// Two Go executables built with the same vulnerable golang.org/x/text
// v0.3.7: one calls the vulnerable ParseAcceptLanguage, the other only
// language.Make. Stock syft inventories both and stock osv-scanner reports
// GO-2022-1059 for both. The scan agent's pinned govulncheck, reading the
// executables without running them, records the first as called and the
// second as imported; a policy that denies only reachable vulnerabilities
// denies the first and allows the second, while a policy without
// reachability denies both. The agent refuses to run without the pinned
// analyzer the policy needs.
func TestReachabilityWithStockGovulncheck(t *testing.T) {
	reachabilityJourney(t, "reach-other", osvArchive(t, reachabilityAdvisory), false, true)
}

// The same against the full Go vulnerability database as OSV publishes it,
// fetched with stock curl: thousands of advisories, none of them scored, so
// the policies deny unscored findings. GO-2022-1059 is still the one the
// executables' golang.org/x/text v0.3.7 brings, called by the first and only
// imported by the second.
func TestReachabilityAgainstTheFullGoVulnerabilityDatabase(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	feed := filepath.Join(t.TempDir(), "all.zip")
	fetch := exec.Command(curl, "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "--max-time", "900", "--max-filesize", "536870912",
		"--output", feed, "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip")
	fetch.Env = []string{"PATH=/usr/bin:/bin"}
	if out, err := fetch.CombinedOutput(); err != nil {
		t.Fatal("the Go vulnerability database", err, string(out))
	}
	archive, err := os.ReadFile(feed)
	if err != nil {
		t.Fatal(err)
	}
	listing, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil || len(listing.File) < 1000 || !slices.ContainsFunc(listing.File, func(f *zip.File) bool { return f.Name == "GO-2022-1059.json" }) {
		t.Fatal("the Go vulnerability database lacks its advisories or GO-2022-1059", err)
	}
	t.Log("OSV Go all.zip:", len(archive), "bytes,", len(listing.File), "advisories, sha256", crypt.Digest(archive))
	reachabilityJourney(t, "reach-full-other", archive, true, false)
}

// reachabilityJourney runs the journey above with a snapshot holding
// archive as the Go feed. Where unscored is set, the policies deny unscored
// findings, since the full database carries no scores. Where console is
// set, stock Chromium also reads the impact in the console.
func reachabilityJourney(t *testing.T, other string, archive []byte, unscored, console bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatal("the Go toolchain is required to build the fixture executables", err)
	}
	syft, scanner, govulncheck := syftTool(t), osvScannerTool(t), govulncheckTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, other)
	defer done()
	// Executables exceed the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "apps", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "app-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	run := func(want bool, env []string, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = append([]string{"PATH=/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false"}, env...), &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}
	calls := 0
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: reachability-"+strconv.Itoa(calls)+"\n"), 0600)
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "b"+strconv.Itoa(calls))
			os.WriteFile(file, body, 0600)
			if method == "PUT" && strings.HasPrefix(target, "/r/") {
				args = append(args, "--upload-file", file)
			} else {
				args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		if code != want {
			t.Fatal(method, target, code, want, text[:n])
		}
		return text[:n]
	}
	// The fixture executables; the toolchain fetches x/text v0.3.7 through
	// the module proxy into the caller's module cache.
	sources := map[string]string{
		"called":   "package main\n\nimport (\n\t\"fmt\"\n\t\"os\"\n\n\t\"golang.org/x/text/language\"\n)\n\nfunc main() {\n\ttags, _, err := language.ParseAcceptLanguage(os.Getenv(\"ACCEPT\"))\n\tfmt.Println(tags, err)\n}\n",
		"imported": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"golang.org/x/text/language\"\n)\n\nfunc main() {\n\tfmt.Println(language.Make(\"en-US\"))\n}\n",
	}
	goEnv := []string{"GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "CGO_ENABLED=0", "GOCACHE=" + filepath.Join(private, "gocache")}
	for _, name := range []string{"GOMODCACHE", "GOPROXY", "GOSUMDB"} {
		if v := os.Getenv(name); v != "" {
			goEnv = append(goEnv, name+"="+v)
		}
	}
	if os.Getenv("GOMODCACHE") == "" {
		goEnv = append(goEnv, "GOMODCACHE="+filepath.Join(root, ".cache/go-mod"))
	}
	executables := map[string][]byte{}
	for name, source := range sources {
		dir := filepath.Join(private, name)
		os.MkdirAll(dir, 0700)
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/"+name+"\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.7\n"), 0600)
		os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0600)
		out := filepath.Join(private, name+".bin")
		build := exec.Command(goTool, "build", "-trimpath", "-o", out, ".")
		build.Dir, build.Env = dir, append(goEnv, "PATH=/usr/bin:/bin", "HOME="+private)
		if raw, err := build.CombinedOutput(); err != nil {
			t.Fatal("build fixture", name, err, string(raw))
		}
		executables[name], _ = os.ReadFile(out)
	}
	// Signed intelligence carrying the Go advisory.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, nil, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, nil, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/Go/all.zip", archive)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": map[string]any{"Go": map[string]string{"path": "osv/v1/Go/all.zip", "sha256": crypt.Digest(archive)}}})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := run(true, nil, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)

	paths := map[string]string{"called": "called/1.0/app", "imported": "imported/1.0/app"}
	for name, path := range paths {
		expect(201, p.sourceOwner, "PUT", "/r/apps/"+path, executables[name])
		sbom := filepath.Join(private, name+".cdx.json")
		run(true, nil, syft, "scan", "file:"+filepath.Join(private, name+".bin"), "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape(path), raw)
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	govulncheckRaw, _ := os.ReadFile(govulncheck)
	agent := []string{"scan-agent", "--config", configFile, "--repository", "apps", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	assess := func(policy map[string]any, withAnalyzer bool) map[string]store.Scan {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"policy": policy})
		expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", body)
		for _, path := range paths {
			body, _ := json.Marshal(map[string]string{"path": path})
			expect(202, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans", body)
		}
		args := agent
		if withAnalyzer {
			args = append(args, "--govulncheck", govulncheck, "--govulncheck-sha256", crypt.Digest(govulncheckRaw))
		}
		run(true, nil, cli, args...)
		out := map[string]store.Scan{}
		for name, path := range paths {
			var s store.Scan
			if raw := expect(200, reader, "GET", "/api/v1/repositories/apps/scans?path="+url.QueryEscape(path), nil); json.Unmarshal([]byte(raw), &s) != nil {
				t.Fatal(raw)
			}
			out[name] = s
		}
		return out
	}
	base := map[string]any{"feed": "osv", "max_cvss": 7.0, "deny_unscored": unscored, "scanner_actors": []string{"scan-bot"}}
	// Without reachability, the package-level finding denies both.
	plain := assess(base, false)
	for name, s := range plain {
		if s.Decision != "denied" || len(s.Findings) == 0 || s.Findings[0].Reachability != "" {
			t.Fatal("package-level", name, s.Decision, s.Status, s.Error, s.Reasons, s.Findings)
		}
	}
	// A policy that denies only reachable vulnerabilities.
	reach := map[string]any{"feed": "osv", "max_cvss": 7.0, "deny_unscored": unscored, "scanner_actors": []string{"scan-bot"}, "analyze_reachability": true, "deny_reachable_only": true}
	body, _ := json.Marshal(map[string]any{"policy": reach})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", body)
	for _, path := range paths {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans", body)
	}
	if out := run(false, nil, cli, agent...); !strings.Contains(out, "govulncheck") {
		t.Fatal("the agent ran without the analyzer the policy needs", out)
	}
	analyzed := assess(reach, true)
	called, imported := analyzed["called"], analyzed["imported"]
	if called.Decision != "denied" || !strings.Contains(called.Scanner, "govulncheck v1.11.0") {
		t.Fatal("called", called.Decision, called.Scanner, called.Error, called.Reasons, called.Findings)
	}
	if imported.Decision != "allowed" || !strings.Contains(strings.Join(imported.Reasons, ";"), "is not reachable: only its package is linked") {
		t.Fatal("imported", imported.Decision, imported.Error, imported.Reasons, imported.Findings)
	}
	evidence := map[string]string{}
	for name, s := range analyzed {
		for _, f := range s.Findings {
			if f.ID == "GO-2022-1059" || strings.Contains(strings.Join(f.Aliases, ","), "GO-2022-1059") || strings.Contains(strings.Join(f.Aliases, ","), "CVE-2022-32149") {
				evidence[name] = f.Reachability + " " + f.ReachabilityTrace
			}
		}
	}
	if evidence["called"] != "called govulncheck: golang.org/x/text/language.ParseAcceptLanguage" || evidence["imported"] != "imported govulncheck: golang.org/x/text/language" {
		t.Fatal("reachability evidence", evidence)
	}
	// Denied bytes are not served; allowed bytes are.
	for name, path := range paths {
		var code bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "Authorization: Bearer "+reader, p.base+"/r/apps/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &code
		cmd.Run()
		if (code.String() == "200") != (name == "imported") {
			t.Fatal("served", name, code.String())
		}
	}
	// Reverse impact carries each executable's exploitability evidence; a
	// VEX statement and then a waiver take precedence over reachability
	// (ADR 0192).
	impactOf := func() map[string]store.ImpactedArtifact {
		t.Helper()
		var impact store.VulnerabilityImpact
		if raw := expect(200, reader, "GET", "/api/v1/impact?vulnerability=CVE-2022-32149", nil); json.Unmarshal([]byte(raw), &impact) != nil {
			t.Fatal("impact", raw)
		}
		out := map[string]store.ImpactedArtifact{}
		for _, a := range impact.Artifacts {
			for name, path := range paths {
				if a.Path == path {
					out[name] = a
				}
			}
		}
		return out
	}
	impact := impactOf()
	if impact["called"].Exploitability != "called" || impact["called"].ReachabilityTrace != "govulncheck: golang.org/x/text/language.ParseAcceptLanguage" ||
		impact["imported"].Exploitability != "imported" || impact["imported"].VEX != nil || impact["called"].Waiver != "" {
		t.Fatal("exploitability", impact)
	}
	purl := ""
	for _, f := range analyzed["imported"].Findings {
		if f.ID == "GO-2022-1059" {
			purl = f.PURL
		}
	}
	vex := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example.test/vex/x-text","author":"acme security","timestamp":"2026-12-19T00:00:00Z","version":1,
 "statements":[{"vulnerability":{"name":"GO-2022-1059"},"products":[{"@id":"` + purl + `"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`)
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vex?path="+url.QueryEscape(paths["imported"]), vex)
	waiver, _ := json.Marshal(map[string]any{"vulnerability": "CVE-2022-32149", "purl_prefix": "pkg:golang/golang.org/x/text@", "reason": "inputs are length-limited upstream",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if console {
		// A build consumed the called executable and its output is deployed
		// at prod, so the console shows every part of the impact; the
		// browser journey records the waiver itself.
		mavenRepositories(t, p.s, p.source, store.Repository{Name: "deploys", Format: "generic", Mode: "hosted", Access: "tenant"},
			store.Repository{Name: "deployed-prod", Format: "generic", Mode: "hosted", Access: "tenant"})
		bundle := []byte("deploy bundle\n")
		expect(201, p.sourceOwner, "PUT", "/r/deploys/deploy/1/deploy.tar", bundle)
		called := crypt.Digest(executables["called"])
		expect(201, p.sourceOwner, "PUT", "/api/v1/builds", []byte(`{"name": "deploy", "number": "1", "modules": [{"id": "deploy", "artifacts": [{"name": "deploy.tar", "sha256": "`+crypt.Digest(bundle)+`"}], "dependencies": [{"id": "app:1.0", "sha256": "`+called+`"}]}]}`))
		expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/prod", []byte(`{"position": 1, "required_approvals": 0, "targets": {"deploys": "deployed-prod"}}`))
		expect(201, p.sourceOwner, "POST", "/api/v1/releases", []byte(`{"name": "rollout", "version": "1", "artifacts": [{"repository": "deploys", "path": "deploy/1/deploy.tar"}]}`))
		expect(200, p.sourceOwner, "POST", "/api/v1/releases/rollout/1/promote", []byte(`{"stage": "prod"}`))
		consoleImpact(t, p.base, reader, p.sourceOwner, waiver, called, crypt.Digest(bundle))
	} else {
		expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/waivers/x-text", waiver)
	}
	impact = impactOf()
	if v := impact["imported"]; v.Exploitability != "not_affected" || v.VEX == nil || v.VEX.Justification != "vulnerable_code_not_in_execute_path" || v.Reachability != "imported" {
		t.Fatal("VEX exploitability", v)
	}
	if v := impact["called"]; v.Exploitability != "waived" || v.Waiver != "x-text" || v.Reachability != "called" {
		t.Fatal("waived exploitability", v)
	}
	t.Log("reachability evidence:", evidence)
}

// The browser half of the reachability journey: stock Chromium (Playwright's
// build) reads a vulnerability's impact in the real console as a reader,
// with axe checking each state, while an administrator records a waiver
// through the API.
const impactBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, reader, owner, waiver] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  const axe = async state => { const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  const summary = id => page.getByRole('status').filter({hasText: id});
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(reader);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Impact', exact: true}).click();
  await page.getByRole('heading', {name: 'Impact', exact: true}).waitFor();
  await axe('impact form');
  await page.getByLabel('Vulnerability ID or alias').fill('CVE-2099-99999');
  await page.getByRole('button', {name: 'Find impact'}).click();
  await page.getByRole('heading', {name: 'No impacted artifacts'}).waitFor();
  out.empty = await summary('CVE-2099-99999').innerText();
  await axe('no impact');
  await page.getByLabel('Vulnerability ID or alias').fill('CVE-2022-32149');
  await page.getByLabel('Build depth').selectOption('4');
  await page.getByRole('button', {name: 'Find impact'}).click();
  const artifacts = page.getByRole('region', {name: 'Impacted artifacts'});
  await artifacts.waitFor();
  out.summary = await summary('CVE-2022-32149').innerText();
  out.artifacts = await artifacts.getByRole('row').allInnerTexts();
  out.builds = await page.getByRole('region', {name: 'Impacted builds'}).getByRole('row').allInnerTexts();
  out.releases = await page.getByRole('region', {name: 'Impacted releases'}).getByRole('row').allInnerTexts();
  await axe('impact');
  const put = await page.request.put(base + '/api/v1/repositories/apps/waivers/x-text', {headers: {Authorization: 'Bearer ' + owner, 'Content-Type': 'application/json', 'Idempotency-Key': 'console-impact-waiver'}, data: waiver});
  out.waiver = put.status();
  await page.getByRole('button', {name: 'Refresh impact'}).click();
  await artifacts.getByText('Waived', {exact: true}).waitFor();
  out.refreshedSummary = await summary('CVE-2022-32149').innerText();
  out.refreshed = await artifacts.getByRole('row').allInnerTexts();
  await axe('impact after a waiver');
  // The allowed executable's own security evidence, from Packages.
  await page.getByRole('link', {name: 'Packages', exact: true}).click();
  await page.getByRole('combobox', {name: /^Repository/}).selectOption('apps');
  await page.getByRole('region', {name: 'Package references'}).getByRole('row').filter({hasText: 'imported/1.0/app'}).getByRole('button', {name: 'Inspect', exact: true}).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('heading', {name: 'Security evidence'}).waitFor();
  await dialog.getByText('snapshot', {exact: false}).first().waitFor();
  out.evidence = await dialog.innerText();
  await axe('security evidence');
  await dialog.getByRole('button', {name: 'Close dialog'}).click();
  out.storage = await page.evaluate(() => localStorage.length + sessionStorage.length);
  out.token = (await page.content()).includes(reader);
} catch (e) {
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText()).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// consoleImpact runs the browser half and checks what the reader saw: the
// called executable first, with its call trace, the build that consumed it
// and the release deployed at prod; the imported one resolved by its VEX
// statement; and, after the waiver, the called one waived and allowed. The
// imported executable's security evidence in Packages shows its
// vulnerability with its alias, module and reachability trace.
func consoleImpact(t *testing.T, base, reader, owner string, waiver []byte, called, bundle string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to drive Chromium; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	axe := filepath.Join(root, "web/node_modules/@axe-core/playwright/dist/index.mjs")
	for _, need := range []string{playwright, axe} {
		if _, err := os.Stat(need); err != nil {
			t.Fatal("Playwright and axe are required at", need, err)
		}
	}
	script := filepath.Join(t.TempDir(), "impact.mjs")
	os.WriteFile(script, []byte(strings.NewReplacer("'PLAYWRIGHT'", "'"+playwright+"'", "'AXE'", "'"+axe+"'").Replace(impactBrowserScript)), 0600)
	var out, errOut bytes.Buffer
	cmd := exec.Command(node, script, base, reader, owner, string(waiver))
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}, &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatal("browser journey", err, errOut.String(), out.String())
	}
	var seen struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                                     []string `json:"errors"`
		Empty, Summary, RefreshedSummary, Evidence string
		Artifacts, Builds, Releases, Refreshed     []string
		Waiver, Storage                            int
		Token                                      bool
	}
	if err := json.Unmarshal(out.Bytes(), &seen); err != nil {
		t.Fatal(err, out.String())
	}
	t.Logf("console impact: %+v", seen)
	// Rows read as rendered, and badges are capitalized.
	row := func(rows []string, n int, want ...string) {
		t.Helper()
		if len(rows) != 3 {
			t.Fatal("rows", rows)
		}
		for _, w := range want {
			if !strings.Contains(strings.ToLower(rows[n]), strings.ToLower(w)) {
				t.Fatal("row", n, "lacks", w, rows)
			}
		}
	}
	if !strings.Contains(seen.Empty, "0 impacted artifacts") || seen.Summary != "CVE-2022-32149 · 2 impacted artifacts · 1 exploitable · 0 unresolved · 1 resolved" ||
		seen.RefreshedSummary != "CVE-2022-32149 · 2 impacted artifacts · 0 exploitable · 0 unresolved · 2 resolved" {
		t.Fatal("summaries", seen.Empty, seen.Summary, seen.RefreshedSummary)
	}
	row(seen.Artifacts, 1, "apps/called/1.0/app", "Vulnerable code called", "Reachability called", "govulncheck: golang.org/x/text/language.ParseAcceptLanguage", "Denied", "sha256:"+called)
	row(seen.Artifacts, 2, "apps/imported/1.0/app", "Not affected (VEX)", "VEX not affected: vulnerable code not in execute path", "Reachability imported", "Allowed")
	row(seen.Refreshed, 1, "apps/called/1.0/app", "Waived", "Waiver x-text", "Reachability called", "Allowed")
	row(seen.Refreshed, 2, "apps/imported/1.0/app", "Not affected (VEX)")
	if len(seen.Builds) != 2 || !strings.Contains(seen.Builds[1], "deploy #1") || !strings.Contains(seen.Builds[1], "sha256:"+called) ||
		len(seen.Releases) != 2 || !strings.Contains(seen.Releases[1], "rollout 1") || !strings.Contains(seen.Releases[1], "prod") || !strings.Contains(seen.Releases[1], "sha256:"+bundle) {
		t.Fatal("builds and releases", seen.Builds, seen.Releases)
	}
	row([]string{"", "", seen.Evidence}, 2, "Security evidence", "Allowed", "Vulnerability", "GO-2022-1059", "CVE-2022-32149", "golang.org/x/text", "imported", "govulncheck: golang.org/x/text/language")
	if seen.Waiver != 200 || len(seen.Errors) != 0 || seen.Storage != 0 || seen.Token || len(seen.Axe) != 5 {
		t.Fatal("browser state", seen.Waiver, seen.Errors, seen.Storage, seen.Token, seen.Axe)
	}
	for _, a := range seen.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
}
