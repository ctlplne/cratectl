//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
)

func gitleaksTool(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-gitleaks-8.30.1/gitleaks")
	if _, err := os.Stat(local); err == nil {
		return local
	}
	if found, err := exec.LookPath("gitleaks"); err == nil {
		return found
	}
	t.Fatal("stock gitleaks is required; integration never silently skips")
	return ""
}

func secretFixtureArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(body)), ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("archive")
	}
	return buffer.Bytes()
}

// The scan agent's pinned gitleaks finds a test credential inside a
// package's nested archive and the policy denies it without ever recording
// the secret; a malicious-package advisory denies a package whatever its
// score; clean content is allowed. The agent refuses to run without the
// pinned secret scanner the policy needs.
func TestSecretAndMaliciousPackagePolicyWithStockScanners(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner, gitleaks := syftTool(t), osvScannerTool(t), gitleaksTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPair(t, "secrets-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "pkg-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false"}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}
	calls := 0
	call := func(token, method, target string, body []byte) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: secrets-"+strconv.Itoa(calls)+"\n"), 0600)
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
		return code, text[:n]
	}
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		code, out := call(token, method, target, body)
		if code != want {
			t.Fatal(method, target, code, want, out)
		}
		return out
	}
	// Signed intelligence with a malicious-package advisory.
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	archive := osvArchive(t, `{"schema_version":"1.6.0","id":"MAL-2099-0001","modified":"2026-12-01T00:00:00Z","summary":"labeled fixture: malicious code in evil-pkg","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`)
	expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/npm/all.zip", archive)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": 1, "published_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "archives": map[string]any{"npm": map[string]string{"path": "osv/v1/npm/all.zip", "sha256": crypt.Digest(archive)}}})
	payloadType := store.IntelligenceManifestType
	pae := filepath.Join(private, "pae")
	os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
	signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)

	// A test credential generated now; it grants nothing anywhere.
	random := rand.New(rand.NewSource(time.Now().UnixNano()))
	letters := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	token := "ghp_"
	for range 36 {
		token += string(letters[random.Intn(len(letters))])
	}
	packages := map[string]struct {
		bytes []byte
		deps  map[string]string
		want  string
	}{
		"clean/1.0/clean.tgz": {secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 1\n"}), map[string]string{"left-pad": "1.3.0"}, "allowed"},
		"leaky/1.0/leaky.tgz": {secretFixtureArchive(t, map[string]string{"package/lib/config.js": "const token = \"" + token + "\";\n"}), map[string]string{"left-pad": "1.3.0"}, "denied"},
		"evil/1.0/evil.tgz":   {secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 2\n"}), map[string]string{"evil-pkg": "1.0.0"}, "denied"},
	}
	for path, pkg := range packages {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, pkg.bytes)
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		npmProject(t, dir, pkg.deps)
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 9.9, "deny_secrets": true, "deny_malicious": true, "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", policy)
	for path := range packages {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	// Package bytes are released only to scanner actors.
	expect(403, p.sourceOwner, "GET", "/api/v1/repositories/pkgs/scans/content?path="+url.QueryEscape("leaky/1.0/leaky.tgz"), nil)
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	gitleaksRaw, _ := os.ReadFile(gitleaks)
	// The tenant's security endpoint receives quarantine notifications,
	// delivered by a worker.
	var mu sync.Mutex
	notified := map[string]string{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var n struct {
			Event string
			Data  struct{ Path string }
		}
		if json.Unmarshal(body, &n) == nil && n.Event == "artifact.quarantined" {
			mu.Lock()
			notified[n.Data.Path] = string(body)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	endpoint, _ := json.Marshal(map[string]any{"upstream": map[string]any{"url": receiver.URL + "/hooks", "networks": []string{"127.0.0.1/32"}}, "events": []string{"artifact.quarantined"}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/notifications/endpoints/security", endpoint)
	// The repository's owner is named in its notifications.
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/owners", []byte(`{"owners": ["scan-bot"]}`))
	workerToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "notify-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := p.s.DB.AuthenticateWorker(context.Background(), workerToken)
	if err != nil {
		t.Fatal(err)
	}
	workerContext, stopWorker := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(workerContext, p.s.DB, p.s.Blobs, worker.Options{Name: "notify-worker", Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
			Lease: 5 * time.Second, Poll: 50 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, Deliver: p.s.DeliverNotification})
	}()
	defer func() { stopWorker(); <-stopped }()

	agent := []string{"scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw)}
	run(false, cli, agent...)
	out := run(true, cli, append(agent, "--gitleaks", gitleaks, "--gitleaks-sha256", crypt.Digest(gitleaksRaw))...)
	if strings.Contains(out, token) {
		t.Fatal("the agent printed the secret")
	}
	// Each newly denied package is notified once, naming its findings and
	// never the secret.
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		mu.Lock()
		count := len(notified)
		mu.Unlock()
		if count >= 2 || time.Now().After(deadline) {
			break
		}
	}
	mu.Lock()
	bodies := map[string]string{}
	for path, body := range notified {
		bodies[path] = body
	}
	mu.Unlock()
	type quarantine struct {
		Event string
		Data  struct {
			Repository, Path, Decision string
			Reasons                    []string
			Kinds                      []string `json:"finding_kinds"`
			Owners                     []string
		}
	}
	var leaky, evil quarantine
	if len(bodies) != 2 || json.Unmarshal([]byte(bodies["leaky/1.0/leaky.tgz"]), &leaky) != nil || json.Unmarshal([]byte(bodies["evil/1.0/evil.tgz"]), &evil) != nil ||
		leaky.Data.Repository != "pkgs" || leaky.Data.Decision != "denied" || !slices.Equal(leaky.Data.Owners, []string{"scan-bot"}) || !slices.Contains(leaky.Data.Kinds, "secret") || !strings.Contains(strings.Join(leaky.Data.Reasons, ";"), "github-pat") ||
		strings.Contains(bodies["leaky/1.0/leaky.tgz"], token[4:]) || evil.Data.Decision != "denied" || !strings.Contains(strings.Join(evil.Data.Reasons, ";"), "MAL-2099-0001") {
		t.Fatal("quarantine notifications", bodies)
	}
	for path, pkg := range packages {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil || s.Decision != pkg.want || strings.Contains(raw, token[4:]) {
			t.Fatal("decision", path, s.Decision, s.Status, s.Error, s.Reasons)
		}
		reasons := strings.Join(s.Reasons, ";")
		switch path {
		case "leaky/1.0/leaky.tgz":
			if !strings.Contains(reasons, "github-pat") || !strings.Contains(reasons, "package/lib/config.js") {
				t.Fatal("secret reason", reasons)
			}
		case "evil/1.0/evil.tgz":
			if !strings.Contains(reasons, "MAL-2099-0001") {
				t.Fatal("malicious reason", reasons)
			}
		}
		code, _ := call(reader, "GET", "/r/pkgs/"+path, nil)
		if (code == 200) != (pkg.want == "allowed") {
			t.Fatal("served", path, code)
		}
	}
	// The console shows the endpoint and both deliveries, and an
	// administrator adds and removes another endpoint there.
	var seen struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                       []string
		Endpoints, Deliveries, Added []string
		Stored, Reader               string
	}
	if err := json.Unmarshal(runBrowserScript(t, notificationBrowserScript, p.base, p.sourceOwner, reader), &seen); err != nil {
		t.Fatal(err)
	}
	t.Logf("console notifications: %+v", seen)
	if len(seen.Endpoints) != 2 || !strings.Contains(seen.Endpoints[1], "security") || !strings.Contains(seen.Endpoints[1], receiver.URL+"/hooks") || !strings.Contains(seen.Endpoints[1], "Quarantined content") {
		t.Fatal("console endpoints", seen.Endpoints)
	}
	if len(seen.Deliveries) != 3 || !strings.Contains(strings.ToLower(seen.Deliveries[1]), "succeeded") || !strings.Contains(strings.ToLower(seen.Deliveries[2]), "succeeded") {
		t.Fatal("console deliveries", seen.Deliveries)
	}
	var stored []store.NotificationEndpoint
	if json.Unmarshal([]byte(seen.Stored), &stored) != nil || len(stored) != 2 || stored[0].Name != "audit-hook" || stored[0].Upstream.URL != "https://hooks.example.test/cratectl" ||
		!slices.Equal(stored[0].Upstream.Networks, []string{"203.0.113.0/24"}) || !slices.Equal(stored[0].Events, []string{"release.*", "identity.emergency_access", "npm.tag.changed", "*.deleted"}) || !slices.Equal(stored[0].Repositories, []string{"apps"}) {
		t.Fatal("endpoint added in the console", seen.Stored)
	}
	if len(seen.Added) != 3 || !strings.Contains(seen.Reader, "Administrator access required") {
		t.Fatal("console states", seen.Added, seen.Reader)
	}
	var left struct{ Items []store.NotificationEndpoint }
	if json.Unmarshal([]byte(expect(200, p.sourceOwner, "GET", "/api/v1/notifications/endpoints", nil)), &left) != nil || len(left.Items) != 1 || left.Items[0].Name != "security" {
		t.Fatal("endpoint removed in the console", left)
	}
	if len(seen.Errors) != 0 || len(seen.Axe) != 3 {
		t.Fatal("browser state", seen.Errors, seen.Axe)
	}
	for _, a := range seen.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
}

// The browser half of the notification journey: stock Chromium reads the
// tenant's endpoints and deliveries as an administrator, adds and removes
// an endpoint, and finds the page closed to a reader.
const notificationBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin, reader] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
let step = 'start';
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  const axe = async state => { step = 'axe ' + state; const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  const connect = async token => {
    step = 'connect';
    await page.goto(base + '/console/');
    await page.getByLabel('Tenant credential').fill(token);
    await page.getByRole('button', {name: 'Connect to installation'}).click();
    await page.getByRole('link', {name: 'Notifications', exact: true}).click();
    await page.getByRole('heading', {name: 'Notifications', exact: true}).waitFor();
  };
  await connect(admin);
  const endpoints = page.getByRole('region', {name: 'Notification endpoints'});
  const deliveries = page.getByRole('region', {name: 'Notification deliveries'});
  await endpoints.waitFor();
  await deliveries.waitFor();
  out.endpoints = await endpoints.getByRole('row').allInnerTexts();
  out.deliveries = await deliveries.getByRole('row').allInnerTexts();
  await axe('endpoints and deliveries');
  step = 'add';
  await page.getByRole('button', {name: 'Add an endpoint'}).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Endpoint name').fill('audit-hook');
  await dialog.getByLabel('Webhook URL').fill('https://hooks.example.test/cratectl');
  await dialog.getByLabel('Allowed networks, one CIDR per line').fill('203.0.113.0/24');
  await dialog.getByLabel('Quarantined content: a scan evaluation denied it').uncheck();
  await dialog.getByLabel('Emergency access granted to provider staff').check();
  await dialog.getByLabel('Releases: recorded, decided, promoted, rolled back or distributed').check();
  await dialog.getByLabel('Other events, one per line (optional)').fill('npm.tag.changed\n*.deleted\n');
  await dialog.getByLabel('Only about these repositories, one per line (optional)').fill('apps');
  await axe('adding an endpoint');
  await dialog.getByRole('button', {name: 'Add endpoint'}).click();
  await dialog.waitFor({state: 'detached'});
  await endpoints.getByRole('row').filter({hasText: 'audit-hook'}).waitFor();
  out.added = await endpoints.getByRole('row').allInnerTexts();
  const listed = await page.request.get(base + '/api/v1/notifications/endpoints', {headers: {Authorization: 'Bearer ' + admin}});
  out.stored = JSON.stringify((await listed.json()).items);
  step = 'remove';
  await page.getByRole('button', {name: 'Remove endpoint audit-hook'}).click();
  await dialog.getByRole('button', {name: 'Remove endpoint'}).click();
  await dialog.waitFor({state: 'detached'});
  await endpoints.getByRole('row').filter({hasText: 'audit-hook'}).waitFor({state: 'detached'});
  step = 'reader';
  await page.getByRole('button', {name: 'Disconnect'}).click();
  await connect(reader);
  out.reader = await page.locator('main').innerText();
  await axe('a reader');
} catch (e) {
  console.error('STEP:', step);
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText().catch(() => 'unreadable')).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// maliciousSample is one OpenSSF malicious-package record sampled from the
// OSV PyPI database, pinned at a version it marks as malicious.
type maliciousSample struct{ id, name, version string }

// sampleMaliciousPackages reads the MAL- records (the OpenSSF Malicious
// Packages project's, as OSV publishes them) of an OSV ecosystem's all.zip
// and returns their count and an evenly spaced, deterministic sample of n
// with a package name the ecosystem's lockfiles accept and a version each
// record marks as malicious.
func sampleMaliciousPackages(t *testing.T, archive []byte, ecosystem string, valid *regexp.Regexp, n int) (int, []maliciousSample) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal("the OSV archive is not a zip", err)
	}
	var names []string
	files := map[string]*zip.File{}
	for _, f := range z.File {
		if strings.HasPrefix(f.Name, "MAL-") && strings.HasSuffix(f.Name, ".json") {
			names = append(names, f.Name)
			files[f.Name] = f
		}
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var samples []maliciousSample
	for start := 0; start < len(names) && len(samples) < n; start++ {
		// Even spacing, moving on to the next record when one is unusable,
		// as a withdrawn one is: OSV no longer calls its package malicious;
		// an ecosystem with no more records than the sample takes them all.
		name := names[start]
		if len(names) > n {
			name = names[(start*len(names)/n+start/n)%len(names)]
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		r, err := files[name].Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(io.LimitReader(r, 1<<20))
		r.Close()
		var record struct {
			ID, Withdrawn string
			Affected      []struct {
				Package  struct{ Name, Ecosystem string }
				Versions []string
				Ranges   []struct {
					Events []map[string]string
				}
			}
		}
		if json.Unmarshal(raw, &record) != nil || record.Withdrawn != "" || len(record.Affected) == 0 || record.Affected[0].Package.Ecosystem != ecosystem || !valid.MatchString(record.Affected[0].Package.Name) {
			continue
		}
		affected := record.Affected[0]
		version := ""
		if len(affected.Versions) > 0 {
			version = affected.Versions[0]
		} else if len(affected.Ranges) > 0 && len(affected.Ranges[0].Events) > 0 {
			// A version inside the range: its last affected version, its
			// introduction, or one below its fix.
			events := affected.Ranges[0].Events
			fixed, last := "", ""
			for _, event := range events[1:] {
				if event["fixed"] != "" {
					fixed = event["fixed"]
				}
				if event["last_affected"] != "" {
					last = event["last_affected"]
				}
			}
			switch introduced := events[0]["introduced"]; {
			case last != "":
				version = last
			case introduced != "0":
				version = introduced
			case fixed != "":
				version = "0.0.0"
			default:
				version = "1.0.0"
			}
		}
		if version == "" || strings.ContainsAny(version, " ;=<>!~") {
			continue
		}
		samples = append(samples, maliciousSample{record.ID, affected.Package.Name, version})
	}
	return len(names), samples
}

// Detection of the OpenSSF malicious-packages feed, measured through
// cratectl's pipeline for PyPI, npm, RubyGems, NuGet, crates.io, Go and
// Maven. Each ecosystem's current OSV
// database, which carries the project's MAL- records, is imported as a
// signed intelligence snapshot; one hundred evenly sampled records are
// pinned in lockfiles (names and versions only: no package is downloaded or
// run), catalogued by stock syft and scanned by the scan agent's stock
// osv-scanner. Every sampled record must deny its package and be named in
// the reasons, and packages that depend only on well-known releases must be
// allowed. Ecosystems with fewer than one hundred records are measured on
// all of them.
func TestMaliciousPackageFeedDetectionWithStockScanners(t *testing.T) {
	for _, ecosystem := range []maliciousEcosystem{
		{name: "PyPI", valid: regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`), project: func(t *testing.T, dir string, pins map[string]string) {
			var lines []string
			for name, version := range pins {
				lines = append(lines, name+"=="+version)
			}
			sort.Strings(lines)
			os.MkdirAll(dir, 0o700)
			os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		}, controls: []map[string]string{
			{"requests": "2.32.3", "urllib3": "2.2.3", "idna": "3.10", "certifi": "2024.8.30", "charset-normalizer": "3.4.0"},
			{"flask": "3.0.3", "werkzeug": "3.0.6", "jinja2": "3.1.5", "markupsafe": "3.0.2", "click": "8.1.8"},
			{"numpy": "2.1.3", "packaging": "24.2", "six": "1.17.0", "attrs": "24.3.0", "pyyaml": "6.0.2"},
		}, vulnerable: map[string]string{"jinja2": "2.10", "requests": "2.19.0"}, advisories: []string{"CVE-2019-10906", "CVE-2018-18074"}},
		{name: "npm", valid: regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$`), project: func(t *testing.T, dir string, pins map[string]string) {
			npmProject(t, dir, pins)
		}, controls: []map[string]string{
			{"react": "18.3.1", "react-dom": "18.3.1", "scheduler": "0.23.2", "loose-envify": "1.4.0", "js-tokens": "4.0.0"},
			{"lodash": "4.17.21", "ms": "2.1.3", "commander": "12.1.0", "semver": "7.6.3", "uuid": "10.0.0"},
			{"express": "4.21.2", "debug": "2.6.9", "cookie": "0.7.1", "mime": "1.6.0", "vary": "1.1.2"},
		}, vulnerable: map[string]string{"lodash": "4.17.20", "minimist": "1.2.5"}, advisories: []string{"CVE-2021-23337", "CVE-2021-44906"}},
		{name: "RubyGems", minimum: 1000, valid: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`), project: func(t *testing.T, dir string, pins map[string]string) {
			specs, deps := []string{}, []string{}
			for name, version := range pins {
				specs, deps = append(specs, "    "+name+" ("+version+")"), append(deps, "  "+name)
			}
			sort.Strings(specs)
			sort.Strings(deps)
			writeLockfile(t, dir, "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n"+strings.Join(specs, "\n")+"\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n"+strings.Join(deps, "\n")+"\n\nBUNDLED WITH\n   2.5.0\n")
		}, controls: []map[string]string{
			{"rack": "3.0.11", "rake": "13.2.1", "json": "2.7.2", "minitest": "5.25.1", "i18n": "1.14.6"},
			{"activesupport": "7.2.1", "concurrent-ruby": "1.3.4", "tzinfo": "2.0.6", "nokogiri": "1.16.7", "racc": "1.8.1"},
		}},
		{name: "NuGet", minimum: 100, valid: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`), project: func(t *testing.T, dir string, pins map[string]string) {
			packages := map[string]any{}
			for name, version := range pins {
				packages[name] = map[string]string{"type": "Direct", "requested": "[" + version + ", )", "resolved": version}
			}
			raw, _ := json.Marshal(map[string]any{"version": 1, "dependencies": map[string]any{"net8.0": packages}})
			writeLockfile(t, dir, "packages.lock.json", string(raw))
		}, controls: []map[string]string{
			{"Newtonsoft.Json": "13.0.3", "Serilog": "4.0.2", "Polly": "8.4.2", "AutoMapper": "13.0.1", "Dapper": "2.1.35"},
			{"xunit": "2.9.2", "Moq": "4.20.72", "FluentAssertions": "6.12.1", "NUnit": "4.2.2", "Humanizer.Core": "2.14.1"},
		}},
		{name: "crates.io", minimum: 10, valid: regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`), project: func(t *testing.T, dir string, pins map[string]string) {
			names := make([]string, 0, len(pins))
			for name := range pins {
				names = append(names, name)
			}
			sort.Strings(names)
			lock := "version = 3\n"
			for _, name := range names {
				lock += "\n[[package]]\nname = \"" + name + "\"\nversion = \"" + pins[name] + "\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
			}
			writeLockfile(t, dir, "Cargo.lock", lock)
		}, controls: []map[string]string{
			{"serde": "1.0.210", "serde_json": "1.0.128", "rand": "0.8.5", "libc": "0.2.159", "log": "0.4.22"},
			{"tokio": "1.40.0", "bytes": "1.7.2", "itoa": "1.0.11", "memchr": "2.7.4", "regex": "1.11.0"},
		}},
		{name: "Go", minimum: 10, valid: regexp.MustCompile(`^[a-z0-9.-]+(/[A-Za-z0-9._~-]+)+$`), project: func(t *testing.T, dir string, pins map[string]string) {
			lines := []string{}
			for module, version := range pins {
				lines = append(lines, "\t"+module+" v"+strings.TrimPrefix(version, "v"))
			}
			sort.Strings(lines)
			writeLockfile(t, dir, "go.mod", "module example.com/fixture\n\ngo 1.22\n\nrequire (\n"+strings.Join(lines, "\n")+"\n)\n")
		}, controls: []map[string]string{
			{"github.com/google/uuid": "1.6.0", "golang.org/x/text": "0.21.0", "github.com/stretchr/testify": "1.9.0", "github.com/pkg/errors": "0.9.1", "gopkg.in/yaml.v3": "3.0.1"},
		}},
		{name: "Maven", minimum: 1, valid: regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`), project: func(t *testing.T, dir string, pins map[string]string) {
			names := make([]string, 0, len(pins))
			for name := range pins {
				names = append(names, name)
			}
			sort.Strings(names)
			dependencies := ""
			for _, name := range names {
				group, artifact, _ := strings.Cut(name, ":")
				dependencies += "<dependency><groupId>" + group + "</groupId><artifactId>" + artifact + "</artifactId><version>" + pins[name] + "</version></dependency>"
			}
			writeLockfile(t, dir, "pom.xml", `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl</groupId><artifactId>fixture</artifactId><version>1.0.0</version><dependencies>`+dependencies+`</dependencies></project>`)
		}, controls: []map[string]string{
			{"org.apache.commons:commons-lang3": "3.17.0", "junit:junit": "4.13.2", "org.slf4j:slf4j-api": "2.0.16", "com.google.code.gson:gson": "2.11.0"},
		}},
	} {
		t.Run(ecosystem.name, func(t *testing.T) { measureMaliciousFeed(t, ecosystem) })
	}
}

// maliciousEcosystem is an OSV ecosystem, how a project pins its packages
// and how many malicious-package records its database must hold. Where
// vulnerable pins known-vulnerable releases, the full database's advisories
// for them must be found with a score: advisories lists their CVE aliases.
type maliciousEcosystem struct {
	name       string
	minimum    int
	valid      *regexp.Regexp
	project    func(t *testing.T, dir string, pins map[string]string)
	controls   []map[string]string
	vulnerable map[string]string
	advisories []string
}

// writeLockfile writes one lockfile into a project directory.
func writeLockfile(t *testing.T, dir, name, body string) {
	t.Helper()
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600) != nil {
		t.Fatal("lockfile", dir, name)
	}
}

func measureMaliciousFeed(t *testing.T, ecosystem maliciousEcosystem) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft, scanner := syftTool(t), osvScannerTool(t)
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	private := t.TempDir()
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "SYFT_CHECK_FOR_APP_UPDATE=false"}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}
	// The current feed, fetched with stock curl and bounded; its digest is
	// what the snapshot signs.
	feedFile := filepath.Join(private, "all.zip")
	run(true, curl, "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "--max-time", "900", "--max-filesize", "536870912",
		"--output", feedFile, "https://osv-vulnerabilities.storage.googleapis.com/"+ecosystem.name+"/all.zip")
	archive, err := os.ReadFile(feedFile)
	if err != nil {
		t.Fatal(err)
	}
	total, samples := sampleMaliciousPackages(t, archive, ecosystem.name, ecosystem.valid, 100)
	minimum := ecosystem.minimum
	if minimum == 0 {
		minimum = 1000
	}
	if total < minimum || len(samples) == 0 || len(samples) < min(100, total)*9/10 {
		t.Fatal("the OSV database lacks the OpenSSF malicious-package records", ecosystem.name, total, len(samples))
	}
	t.Log("OSV", ecosystem.name, "all.zip", len(archive), "bytes, sha256", crypt.Digest(archive), ";", total, "MAL records; sampled", len(samples))

	p, done := newReplicationPair(t, "malicious-"+strings.ToLower(strings.ReplaceAll(ecosystem.name, ".", "-")))
	defer done()
	blobs, err := blob.New(t.TempDir(), 512<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pkgs", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "pkg-consumer")
	scanToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect := func(want int, token, method, target string, body []byte) string {
		t.Helper()
		headers := []string{"Idempotency-Key", "malicious-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
		if !strings.HasPrefix(target, "/r/") && body != nil {
			headers = append(headers, "Content-Type", "application/json")
		}
		w := mavenHTTP(t, p.s, token, method, target, string(body), headers...)
		if w.Code != want {
			t.Fatal(method, target, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	key, public := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	publicPEM, _ := os.ReadFile(public)
	expect(201, p.sourceOwner, "PUT", "/r/intel/osv/v1/"+ecosystem.name+"/all.zip", archive)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	// snapshot signs and imports the archive as one version of the feed.
	snapshot := func(version int, published time.Time) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"feed": "osv", "version": version, "published_at": published.UTC().Format(time.RFC3339), "archives": map[string]any{ecosystem.name: map[string]string{"path": "osv/v1/" + ecosystem.name + "/all.zip", "sha256": crypt.Digest(archive)}}})
		payloadType := store.IntelligenceManifestType
		pae := filepath.Join(private, "pae")
		os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
		signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", pae)
		envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType, "signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
		expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", envelope)
	}
	snapshot(1, time.Now().Add(-time.Minute))

	// Ten packages each depend on ten sampled records; three depend only on
	// well-known releases.
	fixtures := map[string]map[string]string{}
	expected := map[string][]maliciousSample{}
	for n, sample := range samples {
		path := "mal-" + strconv.Itoa(n/10) + "/1.0/mal.tgz"
		if fixtures[path] == nil {
			fixtures[path] = map[string]string{}
		}
		if _, taken := fixtures[path][sample.name]; taken {
			// One pin per name in a lockfile: the next fixture takes it.
			path = "mal-extra-" + strconv.Itoa(n) + "/1.0/mal.tgz"
			fixtures[path] = map[string]string{}
		}
		fixtures[path][sample.name] = sample.version
		expected[path] = append(expected[path], sample)
	}
	controls := map[string]bool{}
	for n, pins := range ecosystem.controls {
		path := "control-" + strconv.Itoa(n) + "/1.0/control.tgz"
		fixtures[path], controls[path] = pins, true
	}
	const vulnerablePath = "vulnerable/1.0/vulnerable.tgz"
	if ecosystem.vulnerable != nil {
		fixtures[vulnerablePath] = ecosystem.vulnerable
	}
	for path, pins := range fixtures {
		expect(201, p.sourceOwner, "PUT", "/r/pkgs/"+path, secretFixtureArchive(t, map[string]string{"package/index.js": "module.exports = 1\n"}))
		dir := filepath.Join(private, strings.ReplaceAll(path, "/", "-"))
		ecosystem.project(t, dir, pins)
		sbom := dir + ".cdx.json"
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/sbom?path="+url.QueryEscape(path), raw)
	}
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 10.0, "deny_malicious": true, "scanner_actors": []string{"scan-bot"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vulnerability-policy", policy)
	for path := range fixtures {
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans", body)
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	scannerRaw, _ := os.ReadFile(scanner)
	started := time.Now()
	run(true, cli, "scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw))
	scanned := time.Since(started)
	detected, missed := 0, []string{}
	matched := map[string]store.Finding{}
	for path := range fixtures {
		raw := expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(path), nil)
		var s store.Scan
		if json.Unmarshal([]byte(raw), &s) != nil {
			t.Fatal("scan", path, raw)
		}
		reasons := strings.Join(s.Reasons, ";")
		if path == vulnerablePath {
			found := map[string]float64{}
			for _, f := range s.Findings {
				for _, id := range append([]string{f.ID}, f.Aliases...) {
					if slices.Contains(ecosystem.advisories, id) && f.CVSS > 0 {
						found[id], matched[id] = f.CVSS, f
					}
				}
			}
			if s.Status != "complete" || len(found) != len(ecosystem.advisories) {
				t.Fatal("the full database's advisories for known-vulnerable releases were not all found with scores", ecosystem.advisories, s.Status, s.Findings)
			}
			t.Log("known-vulnerable releases:", len(s.Findings), "findings, including", found)
			continue
		}
		if _, control := controls[path]; control {
			if s.Decision != "allowed" || strings.Contains(reasons, "MAL-") {
				t.Fatal("a control package was not allowed", path, s.Decision, s.Reasons)
			}
			continue
		}
		if s.Decision != "denied" {
			t.Fatal("a package depending on malicious releases was not denied", path, s.Decision, s.Status, s.Error)
		}
		for _, sample := range expected[path] {
			if strings.Contains(reasons, sample.id+" marks ") {
				detected++
			} else {
				missed = append(missed, sample.id+" "+sample.name+"=="+sample.version)
			}
		}
	}
	t.Log("detected", detected, "of", len(samples), "sampled records; controls allowed", len(controls), "; agent", scanned.Round(time.Second))
	if detected != len(samples) {
		t.Fatal("sampled malicious-package records were not detected", missed)
	}
	if ecosystem.vulnerable == nil {
		return
	}
	// A VEX statement and a waiver suppress real advisories from the full
	// database: the first not_affected for the exact release, the second
	// waived for the package.
	vexed, waived := matched[ecosystem.advisories[0]], matched[ecosystem.advisories[1]]
	vex, _ := json.Marshal(map[string]any{"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://acme.example.test/vex/full-feed", "author": "acme security",
		"timestamp": time.Now().UTC().Format(time.RFC3339), "version": 1, "statements": []map[string]any{{"vulnerability": map[string]string{"name": ecosystem.advisories[0]},
			"products": []map[string]string{{"@id": vexed.PURL}}, "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}}})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/vex?path="+url.QueryEscape(vulnerablePath), vex)
	prefix, _, _ := strings.Cut(waived.PURL, "@")
	waiver, _ := json.Marshal(map[string]any{"vulnerability": ecosystem.advisories[1], "purl_prefix": prefix + "@", "reason": "compensating control",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/pkgs/waivers/full-feed", waiver)
	expect(200, p.sourceOwner, "POST", "/api/v1/repositories/pkgs/scans/evaluate", nil)
	var s store.Scan
	if json.Unmarshal([]byte(expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(vulnerablePath), nil)), &s) != nil {
		t.Fatal("scan of the known-vulnerable releases")
	}
	reasons := strings.Join(s.Reasons, ";")
	if !strings.Contains(reasons, vexed.ID+" in "+vexed.Package+"@"+vexed.Version+" suppressed by VEX (not_affected)") ||
		!strings.Contains(reasons, waived.ID+" in "+waived.Package+"@"+waived.Version+" waived by full-feed") {
		t.Fatal("VEX and a waiver did not suppress the full database's advisories", s.Reasons)
	}
	t.Log("suppressed", vexed.ID, "by VEX and", waived.ID, "by a waiver")
	// A new snapshot of the database is applied by the next agent run, with
	// no rescan request, and the suppressions hold.
	snapshot(2, time.Now())
	rescan := run(true, cli, "scan-agent", "--config", configFile, "--repository", "pkgs", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerRaw))
	if !strings.Contains(rescan, `"snapshot_version":2`) || !strings.Contains(rescan, vulnerablePath) {
		t.Fatal("the new snapshot did not rescan the assessed content", rescan)
	}
	if json.Unmarshal([]byte(expect(200, reader, "GET", "/api/v1/repositories/pkgs/scans?path="+url.QueryEscape(vulnerablePath), nil)), &s) != nil || s.SnapshotVersion != 2 ||
		!strings.Contains(strings.Join(s.Reasons, ";"), vexed.ID+" in "+vexed.Package+"@"+vexed.Version+" suppressed by VEX (not_affected)") {
		t.Fatal("the rescan against snapshot 2", s.SnapshotVersion, s.Reasons)
	}
	t.Log("snapshot 2 rescanned the assessed content without a request")
}
