//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

func osvScannerTool(t *testing.T) string {
	t.Helper()
	if found, err := exec.LookPath("osv-scanner"); err == nil {
		return found
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(root, ".cache/cratectl-osv-scanner-2.7.1/osv-scanner")
	if _, err := os.Stat(local); err != nil {
		t.Fatal("stock osv-scanner is required; integration never silently skips", err)
	}
	return local
}

// osvArchive builds an OSV database archive from labeled test advisories.
func osvArchive(t *testing.T, advisories ...string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	z := zip.NewWriter(&buffer)
	for n, advisory := range advisories {
		w, err := z.Create("advisory-" + strconv.Itoa(n) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(advisory))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func osvAdvisory(id, alias, name, fixed, cvss string) string {
	severity := ``
	if cvss != "" {
		severity = `,"severity":[{"type":"CVSS_V3","score":"` + cvss + `"}]`
	}
	return `{"schema_version":"1.6.0","id":"` + id + `","modified":"2026-12-01T00:00:00Z","published":"2026-11-01T00:00:00Z","summary":"labeled fixture advisory","aliases":["` + alias + `"],` +
		`"affected":[{"package":{"ecosystem":"npm","name":"` + name + `","purl":"pkg:npm/` + name + `"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]` + severity + `}`
}

// The intake security workflow end to end with stock tools. Labeled OSV
// advisories are packaged as an offline database, published with curl and
// activated by a manifest signed outside cratectl with OpenSSL; replays,
// untrusted keys and digest mismatches are refused. Stock syft SBOMs are
// scanned by stock osv-scanner in an isolated subprocess; the repository's
// policy denies a high-scoring finding and a denied license, allows clean
// bytes, and leaves unscanned or stale-snapshot content unassessed, which
// review keeps from being served. Waivers and VEX suppress findings, a new
// snapshot forces rescans, and the results match the labeled ground truth.
func TestIntakeSecurityWorkflowWithStockScannerAndSigner(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	syft := syftTool(t)
	p, done := newReplicationPair(t, "assessment-other")
	defer done()
	scanner := osvScannerTool(t)
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "apps", Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true})
	reader := provisionReader(t, p, "app-consumer")
	private := t.TempDir()
	scanToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "scan-bot", "writer", scanToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	scannerBinary, err := os.ReadFile(scanner)
	if err != nil {
		t.Fatal(err)
	}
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
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: assess-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != nil {
			file := filepath.Join(private, "b"+strconv.Itoa(calls))
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+file)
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
			t.Fatal(method, target, "got", code, "want", want, out)
		}
		return out
	}
	upload := func(token, repo, path string, raw []byte) {
		t.Helper()
		file := filepath.Join(private, "upload")
		os.WriteFile(file, raw, 0600)
		header := filepath.Join(private, "up-auth")
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600)
		if code := run(true, curl, "--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header, "--upload-file", file, p.base+"/r/"+repo+"/"+path); code != "201" {
			t.Fatal("upload", path, code)
		}
	}

	// Feed signing keys live outside cratectl.
	key, public, rogue := filepath.Join(private, "feed.pem"), filepath.Join(private, "feed.pub"), filepath.Join(private, "rogue.pem")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", rogue)
	publicPEM, _ := os.ReadFile(public)
	sign := func(signer string, manifest map[string]any) []byte {
		t.Helper()
		payload, _ := json.Marshal(manifest)
		pae := filepath.Join(private, "pae")
		payloadType := store.IntelligenceManifestType
		os.WriteFile(pae, []byte("DSSEv1 "+strconv.Itoa(len(payloadType))+" "+payloadType+" "+strconv.Itoa(len(payload))+" "+string(payload)), 0600)
		signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", signer, "-in", pae)
		envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "payloadType": payloadType,
			"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
		return envelope
	}
	// Labeled corpus, version 1.
	v1 := osvArchive(t,
		osvAdvisory("CRATECTL-TEST-0001", "CVE-2099-0001", "lodash", "4.17.21", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
		osvAdvisory("CRATECTL-TEST-0002", "CVE-2099-0002", "minimist", "1.2.6", ""))
	upload(p.sourceOwner, "intel", "osv/v1/npm/all.zip", v1)
	feed, _ := json.Marshal(map[string]any{"public_keys": []string{string(publicPEM)}, "repository": "intel", "max_age_seconds": 86400})
	expect(403, reader, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	expect(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", feed)
	now := time.Now().UTC()
	manifest := func(version int64, published time.Time, path string, raw []byte) map[string]any {
		return map[string]any{"feed": "osv", "version": version, "published_at": published.Format(time.RFC3339), "archives": map[string]any{"npm": map[string]string{"path": path, "sha256": crypt.Digest(raw)}}}
	}
	expect(409, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(rogue, manifest(1, now.Add(-time.Hour), "osv/v1/npm/all.zip", v1)))
	expect(409, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(1, now.Add(-time.Hour), "osv/v1/npm/all.zip", []byte("other bytes"))))
	expect(403, reader, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(1, now.Add(-time.Hour), "osv/v1/npm/all.zip", v1)))
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(1, now.Add(-time.Hour), "osv/v1/npm/all.zip", v1)))
	if out := expect(409, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(1, now.Add(-time.Hour), "osv/v1/npm/all.zip", v1))); !strings.Contains(out, "intelligence_rollback") {
		t.Fatal("replayed snapshot", out)
	}
	if out := expect(200, reader, "GET", "/api/v1/intelligence/feeds/osv", nil); !strings.Contains(out, `"version":1`) || !strings.Contains(out, `"stale":false`) {
		t.Fatal("feed status", out)
	}

	// Artifacts with syft SBOMs; ground truth per artifact.
	type fixture struct {
		path, sbom string
		deps       map[string]string
		licenses   map[string]string
	}
	fixtures := []fixture{
		{"acme-app/1.0/app.tgz", "app1", map[string]string{"lodash": "4.17.20", "minimist": "1.2.5"}, nil},
		{"acme-app/2.0/app.tgz", "app2", map[string]string{"lodash": "4.17.21", "minimist": "1.2.6"}, nil},
		{"acme-tool/1.0/tool.tgz", "tool", map[string]string{"left-pad": "1.3.0"}, map[string]string{"left-pad": "GPL-3.0-only"}},
	}
	for _, f := range fixtures {
		upload(p.sourceOwner, "apps", f.path, []byte(f.path+" bytes\n"))
		dir := filepath.Join(private, f.sbom)
		npmProject(t, dir, f.deps, f.licenses)
		sbom := filepath.Join(private, f.sbom+".cdx.json")
		run(true, syft, "scan", "dir:"+dir, "-o", "cyclonedx-json="+sbom)
		raw, _ := os.ReadFile(sbom)
		expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape(f.path), raw)
	}
	upload(p.sourceOwner, "apps", "unscanned/1.0/x.tgz", []byte("no sbom\n"))
	policy, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 7.0, "deny_unscored": false, "denied_licenses": []string{"GPL-3.0-only"}, "scanner_actors": []string{"scan-bot"}}})
	expect(403, reader, "PUT", "/api/v1/repositories/apps/vulnerability-policy", policy)
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", policy)
	pull := func(path string) int {
		code, _ := call(reader, "GET", "/r/apps/"+path, nil)
		return code
	}
	tokenFile := filepath.Join(private, "scan-bot.token")
	os.WriteFile(tokenFile, []byte(scanToken), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": tokenFile})
	configFile := filepath.Join(private, "scan-bot.json")
	os.WriteFile(configFile, config, 0600)
	agent := func() string {
		t.Helper()
		return run(true, cli, "scan-agent", "--config", configFile, "--repository", "apps", "--osv-scanner", scanner, "--osv-scanner-sha256", crypt.Digest(scannerBinary))
	}
	request := func(path string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"path": path})
		expect(202, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans", body)
	}
	read := func(path string) store.Scan {
		t.Helper()
		var s store.Scan
		if out := expect(200, reader, "GET", "/api/v1/repositories/apps/scans?path="+url.QueryEscape(path), nil); json.Unmarshal([]byte(out), &s) != nil {
			t.Fatal("scan", out)
		}
		return s
	}
	scan := func(path string) store.Scan {
		t.Helper()
		request(path)
		agent()
		return read(path)
	}
	ids := func(s store.Scan) string {
		out := []string{}
		for _, f := range s.Findings {
			out = append(out, f.ID)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	if code := pull("acme-app/2.0/app.tgz"); code == 200 {
		t.Fatal("unassessed content was served under review")
	}
	body, _ := json.Marshal(map[string]string{"path": "acme-app/1.0/app.tgz"})
	expect(403, reader, "POST", "/api/v1/repositories/apps/scans", body)
	stale, _ := json.Marshal(store.ScanResult{Path: "acme-app/1.0/app.tgz", ArtifactDigest: crypt.Digest([]byte("acme-app/1.0/app.tgz bytes\n")), SnapshotVersion: 0, Scanner: "osv", Status: "complete", Findings: []store.Finding{}})
	expect(409, scanToken, "POST", "/api/v1/repositories/apps/scans/results", stale)
	truth := map[string]struct {
		ids      string
		decision string
	}{
		"acme-app/1.0/app.tgz":   {"CRATECTL-TEST-0001,CRATECTL-TEST-0002", "denied"},
		"acme-app/2.0/app.tgz":   {"", "allowed"},
		"acme-tool/1.0/tool.tgz": {"", "denied"},
		"unscanned/1.0/x.tgz":    {"", "unassessed"},
	}
	for path := range truth {
		request(path)
	}
	if s := read("acme-app/2.0/app.tgz"); s.Status != "pending" || s.Decision != "unassessed" {
		t.Fatal("pending scan", s.Status, s.Decision)
	}
	// Only the policy's scanner actors report results.
	forged, _ := json.Marshal(store.ScanResult{Path: "acme-app/1.0/app.tgz", ArtifactDigest: crypt.Digest([]byte("acme-app/1.0/app.tgz bytes\n")), SnapshotVersion: 1, Scanner: "forged", Status: "complete", Findings: []store.Finding{}})
	expect(403, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans/results", forged)
	t.Log(agent())
	for path, want := range truth {
		s := read(path)
		if ids(s) != want.ids || s.Decision != want.decision || !strings.Contains(s.Isolation, "separate scanner process") || s.Status == "pending" {
			t.Fatal("ground truth", path, ids(s), s.Decision, s.Status, s.Error, s.Reasons)
		}
	}
	if s := scan("acme-app/1.0/app.tgz"); s.Findings[0].CVSS < 9 || !slices.Contains(s.Findings[0].Aliases, "CVE-2099-0001") {
		t.Fatal("severity and aliases", s.Findings)
	}
	if s := scan("acme-tool/1.0/tool.tgz"); !strings.Contains(strings.Join(s.Reasons, ";"), "GPL-3.0-only") {
		t.Fatal("license reason", s.Reasons)
	}
	if s := scan("unscanned/1.0/x.tgz"); s.Status != "failed" || !strings.Contains(s.Error, "no SBOM") {
		t.Fatal("missing SBOM", s)
	}
	for path, want := range map[string]int{"acme-app/1.0/app.tgz": 403, "acme-app/2.0/app.tgz": 200, "acme-tool/1.0/tool.tgz": 403} {
		if code := pull(path); code != want && !(want == 403 && code == 404) {
			t.Fatal("served", path, code, want)
		}
	}
	if code := pull("unscanned/1.0/x.tgz"); code == 200 {
		t.Fatal("an unscanned artifact was served")
	}
	// Waivers and VEX.
	waiver, _ := json.Marshal(map[string]any{"vulnerability": "CVE-2099-0001", "purl_prefix": "pkg:npm/lodash@", "reason": "compensating control in front of the app", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	expect(403, reader, "PUT", "/api/v1/repositories/apps/waivers/lodash-proto", waiver)
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/waivers/lodash-proto", waiver)
	if code := pull("acme-app/1.0/app.tgz"); code != 200 {
		t.Fatal("waived content refused", code)
	}
	expired, _ := json.Marshal(map[string]any{"vulnerability": "CVE-2099-0001", "purl_prefix": "pkg:npm/lodash@", "reason": "old", "expires_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)})
	expect(409, p.sourceOwner, "PUT", "/api/v1/repositories/apps/waivers/expired", expired)
	expect(200, p.sourceOwner, "DELETE", "/api/v1/repositories/apps/waivers/lodash-proto", nil)
	if code := pull("acme-app/1.0/app.tgz"); code == 200 {
		t.Fatal("served after the waiver was removed")
	}
	vex := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example.test/vex/1","author":"acme security","timestamp":"2026-12-16T00:00:00Z","version":1,
 "statements":[{"vulnerability":{"name":"CVE-2099-0001"},"products":[{"@id":"pkg:npm/lodash@4.17.20"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`)
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vex?path="+url.QueryEscape("acme-app/1.0/app.tgz"), vex)
	if code := pull("acme-app/1.0/app.tgz"); code != 200 {
		t.Fatal("VEX not_affected did not suppress the finding", code)
	}
	// A new snapshot makes earlier scans stale until rescanned.
	v2 := osvArchive(t,
		osvAdvisory("CRATECTL-TEST-0001", "CVE-2099-0001", "lodash", "4.17.21", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
		osvAdvisory("CRATECTL-TEST-0002", "CVE-2099-0002", "minimist", "1.2.6", ""),
		osvAdvisory("CRATECTL-TEST-0003", "CVE-2099-0003", "minimist", "1.2.7", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"))
	upload(p.sourceOwner, "intel", "osv/v2/npm/all.zip", v2)
	expect(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(2, now, "osv/v2/npm/all.zip", v2)))
	expect(409, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(key, manifest(3, now.Add(-2*time.Hour), "osv/v2/npm/all.zip", v2)))
	expect(200, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans/evaluate", nil)
	if code := pull("acme-app/2.0/app.tgz"); code == 200 {
		t.Fatal("served on a superseded snapshot")
	}
	// The agent's queue offers every scan made against the older snapshot,
	// so the new snapshot is applied without a rescan request.
	if out := agent(); !strings.Contains(out, `"snapshot_version":2`) || !strings.Contains(out, "acme-app/2.0/app.tgz") {
		t.Fatal("rescan of scans against the superseded snapshot", out)
	}
	var s2 store.Scan
	json.Unmarshal([]byte(expect(200, reader, "GET", "/api/v1/repositories/apps/scans?path="+url.QueryEscape("acme-app/2.0/app.tgz"), nil)), &s2)
	if ids(s2) != "CRATECTL-TEST-0003" || s2.Decision != "denied" || s2.SnapshotVersion != 2 {
		t.Fatal("rescan ground truth", ids(s2), s2.Decision, s2.Reasons)
	}
	if s := read("acme-tool/1.0/tool.tgz"); s.Decision != "denied" || s.SnapshotVersion != 2 || !strings.Contains(strings.Join(s.Reasons, ";"), "GPL-3.0-only") {
		t.Fatal("the rescan dropped the license denial", s.Decision, s.SnapshotVersion, s.Reasons)
	}
	// Current scans leave the queue; a rescan request queues them again.
	if out := agent(); strings.Contains(out, "acme-app/2.0/app.tgz") {
		t.Fatal("a scan against the current snapshot was queued again", out)
	}
	expect(202, p.sourceOwner, "POST", "/api/v1/repositories/apps/scans/rescan", nil)
	if out := agent(); !strings.Contains(out, "acme-app/2.0/app.tgz") {
		t.Fatal("a rescan request did not queue the scan", out)
	}
	if code := pull("acme-app/2.0/app.tgz"); code == 200 {
		t.Fatal("newly vulnerable content was served")
	}
	expect(404, p.replicaAdmin, "GET", "/api/v1/repositories/apps/scans?path="+url.QueryEscape("acme-app/2.0/app.tgz"), nil)

	// Reverse impact: which artifacts carry a vulnerability (queried by
	// alias) and which builds consumed them.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "deploys", Format: "generic", Mode: "hosted", Access: "tenant"})
	upload(p.sourceOwner, "deploys", "deploy/1/deploy.tar", []byte("deploy bundle\n"))
	upload(p.sourceOwner, "deploys", "fleet/1/fleet.tar", []byte("fleet rollout\n"))
	app2 := crypt.Digest([]byte("acme-app/2.0/app.tgz bytes\n"))
	deploy := crypt.Digest([]byte("deploy bundle\n"))
	expect(201, p.sourceOwner, "PUT", "/api/v1/builds", []byte(`{"name": "deploy", "number": "1", "modules": [{"id": "deploy", "artifacts": [{"name": "deploy.tar", "sha256": "`+deploy+`"}], "dependencies": [{"id": "acme-app:2.0", "sha256": "`+app2+`"}]}]}`))
	expect(201, p.sourceOwner, "PUT", "/api/v1/builds", []byte(`{"name": "fleet", "number": "1", "modules": [{"id": "fleet", "artifacts": [{"name": "fleet.tar", "sha256": "`+crypt.Digest([]byte("fleet rollout\n"))+`"}], "dependencies": [{"id": "deploy:1", "sha256": "`+deploy+`"}]}]}`))
	var impact store.VulnerabilityImpact
	if out := expect(200, reader, "GET", "/api/v1/impact?vulnerability=CVE-2099-0003&depth=4", nil); json.Unmarshal([]byte(out), &impact) != nil {
		t.Fatal("impact", out)
	}
	affected := []string{}
	for _, a := range impact.Artifacts {
		affected = append(affected, a.Repository+"/"+a.Path+"@"+a.Decision)
	}
	builds := []string{}
	for _, b := range impact.Builds {
		builds = append(builds, b.Name+"#"+b.Number+"@"+strconv.Itoa(b.Depth))
	}
	if strings.Join(affected, ",") != "apps/acme-app/1.0/app.tgz@denied,apps/acme-app/2.0/app.tgz@denied" || strings.Join(builds, ",") != "deploy#1@1,fleet#1@2" {
		t.Fatal("reverse impact", affected, builds)
	}
	if out := expect(200, p.replicaAdmin, "GET", "/api/v1/impact?vulnerability=CVE-2099-0003", nil); strings.Contains(out, "acme-app") {
		t.Fatal("another tenant saw the impact", out)
	}
	if len(impact.Releases) != 0 {
		t.Fatal("an impact named releases before any was recorded", impact.Releases)
	}
	// Deployment tracking: the deploy bundle, output of a build that consumed
	// the vulnerable app, goes out in a release promoted to prod, so the
	// impact names the release and where it is deployed.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "deployed-prod", Format: "generic", Mode: "hosted", Access: "tenant"})
	expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/prod", []byte(`{"position": 1, "required_approvals": 0, "targets": {"deploys": "deployed-prod"}}`))
	expect(201, p.sourceOwner, "POST", "/api/v1/releases", []byte(`{"name": "rollout", "version": "1", "artifacts": [{"repository": "deploys", "path": "deploy/1/deploy.tar"}]}`))
	expect(201, p.sourceOwner, "POST", "/api/v1/releases", []byte(`{"name": "fleet-rollout", "version": "1", "artifacts": [{"repository": "deploys", "path": "fleet/1/fleet.tar"}]}`))
	expect(200, p.sourceOwner, "POST", "/api/v1/releases/rollout/1/promote", []byte(`{"stage": "prod"}`))
	impact = store.VulnerabilityImpact{}
	if out := expect(200, reader, "GET", "/api/v1/impact?vulnerability=CVE-2099-0003&depth=1", nil); json.Unmarshal([]byte(out), &impact) != nil ||
		len(impact.Releases) != 1 || impact.Releases[0].Name != "rollout" || impact.Releases[0].Version != "1" ||
		strings.Join(impact.Releases[0].Stages, ",") != "prod" || strings.Join(impact.Releases[0].Digests, ",") != deploy {
		t.Fatal("impact on deployed releases", out)
	}
	// fleet's bundle is impacted only at depth 2, so its release appears then,
	// not deployed anywhere.
	impact = store.VulnerabilityImpact{}
	out := expect(200, reader, "GET", "/api/v1/impact?vulnerability=CVE-2099-0003&depth=4", nil)
	deployed := map[string]string{}
	if json.Unmarshal([]byte(out), &impact) == nil {
		for _, r := range impact.Releases {
			deployed[r.Name+"@"+r.Version] = strings.Join(r.Stages, ",")
		}
	}
	if len(deployed) != 2 || deployed["rollout@1"] != "prod" || deployed["fleet-rollout@1"] != "" {
		t.Fatal("impact on releases of transitively impacted builds", out)
	}
	if out := expect(200, p.replicaAdmin, "GET", "/api/v1/impact?vulnerability=CVE-2099-0003", nil); strings.Contains(out, "rollout") {
		t.Fatal("another tenant saw the deployments", out)
	}

	// Maturity: clean bytes wait out the policy's maturity period.
	upload(p.sourceOwner, "apps", "fresh/1.0/fresh.tgz", []byte("fresh bytes\n"))
	freshDir := filepath.Join(private, "fresh")
	npmProject(t, freshDir, map[string]string{"left-pad": "1.3.0"})
	freshSBOM := filepath.Join(private, "fresh.cdx.json")
	run(true, syft, "scan", "dir:"+freshDir, "-o", "cyclonedx-json="+freshSBOM)
	rawFresh, _ := os.ReadFile(freshSBOM)
	expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape("fresh/1.0/fresh.tgz"), rawFresh)
	matured := func(seconds int) []byte {
		raw, _ := json.Marshal(map[string]any{"policy": map[string]any{"feed": "osv", "max_cvss": 7.0, "denied_licenses": []string{"GPL-3.0-only"}, "scanner_actors": []string{"scan-bot"}, "min_age_seconds": seconds}})
		return raw
	}
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", matured(3600))
	if s := scan("fresh/1.0/fresh.tgz"); s.Decision != "unassessed" || len(s.Findings) != 0 || !strings.Contains(strings.Join(s.Reasons, ";"), "maturity period") {
		t.Fatal("maturity period", s.Decision, s.Reasons)
	}
	if code := pull("fresh/1.0/fresh.tgz"); code == 200 {
		t.Fatal("immature content was served")
	}
	time.Sleep(1100 * time.Millisecond)
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", matured(1))
	if code := pull("fresh/1.0/fresh.tgz"); code != 200 {
		t.Fatal("matured clean content was refused", code)
	}

	// The worker releases held content once its maturity period ends, with
	// no policy change and as no actor with a grant (ADR 0164).
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", matured(20))
	upload(p.sourceOwner, "apps", "later/1.0/later.tgz", []byte("later bytes\n"))
	stored := time.Now()
	expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape("later/1.0/later.tgz"), rawFresh)
	if s := scan("later/1.0/later.tgz"); s.Decision != "unassessed" || !strings.Contains(strings.Join(s.Reasons, ";"), "maturity period") {
		t.Fatal("maturity hold before the scheduled release", s.Decision, s.Reasons)
	}
	if code := pull("later/1.0/later.tgz"); code == 200 {
		t.Fatal("held content was served")
	}
	workerToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "maturity-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	workerIdentity, err := p.s.DB.AuthenticateWorker(context.Background(), workerToken)
	if err != nil {
		t.Fatal(err)
	}
	var notices sync.Mutex
	released := []worker.Notice{}
	workerContext, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(workerContext, p.s.DB, p.s.Blobs, worker.Options{Name: "maturity-worker", Identities: []store.WorkerIdentity{workerIdentity}, EventConcurrency: 1,
			IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: 5 * time.Second, Poll: 200 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20,
			MaxEventBytes: 1 << 20, Notice: func(n worker.Notice) {
				if strings.HasPrefix(n.State, "maturity_") || strings.HasPrefix(n.State, "waiver_expired_") || strings.HasPrefix(n.State, "intelligence_stale_") {
					notices.Lock()
					released = append(released, n)
					notices.Unlock()
				}
			}})
	}()
	var stopOnce sync.Once
	var workerErr error
	stopWorker := func() {
		stopOnce.Do(func() { stop(); workerErr = <-stopped })
	}
	defer stopWorker()
	served := 0
	for deadline := stored.Add(80 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if served = pull("later/1.0/later.tgz"); served == 200 {
			break
		}
	}
	if served != 200 || time.Since(stored) < 20*time.Second {
		t.Fatal("the worker did not release matured content at the end of its period", served, time.Since(stored))
	}
	if s := read("later/1.0/later.tgz"); s.Decision != "allowed" {
		t.Fatal("released scan", s.Decision, s.Reasons)
	}
	t.Logf("released after %.1fs", time.Since(stored).Seconds())
	// A release of the allowed archive; its evidence is exported at the end.
	expect(201, p.sourceOwner, "POST", "/api/v1/releases", []byte(`{"name": "later", "version": "1.0", "artifacts": [{"repository": "apps", "path": "later/1.0/later.tgz"}]}`))

	// When a waiver expires, the finding it suppressed counts again, with no
	// policy change.
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/vulnerability-policy", policy)
	upload(p.sourceOwner, "apps", "waived/1.0/app.tgz", []byte("waived bytes\n"))
	rawApp, _ := os.ReadFile(filepath.Join(private, "app1.cdx.json"))
	expect(201, p.sourceOwner, "PUT", "/api/v1/repositories/apps/sbom?path="+url.QueryEscape("waived/1.0/app.tgz"), rawApp)
	if s := scan("waived/1.0/app.tgz"); s.Decision != "denied" {
		t.Fatal("unwaived finding", s.Decision, s.Reasons)
	}
	// minimist's finding stays waived for an hour; lodash's for seconds.
	accepted, _ := json.Marshal(map[string]any{"vulnerability": "CVE-2099-0003", "purl_prefix": "pkg:npm/minimist@", "reason": "accepted until the next release",
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/waivers/minimist-accepted", accepted)
	expiring, _ := json.Marshal(map[string]any{"vulnerability": "CVE-2099-0001", "purl_prefix": "pkg:npm/lodash@", "reason": "until the upgrade ships",
		"expires_at": time.Now().Add(6 * time.Second).UTC().Format(time.RFC3339)})
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/apps/waivers/lodash-until-upgrade", expiring)
	if code := pull("waived/1.0/app.tgz"); code != 200 {
		s := read("waived/1.0/app.tgz")
		t.Fatal("waived content refused", code, s.Decision, s.Reasons)
	}
	waived := time.Now()
	for deadline := waived.Add(60 * time.Second); time.Now().Before(deadline) && pull("waived/1.0/app.tgz") == 200; time.Sleep(500 * time.Millisecond) {
	}
	if s := read("waived/1.0/app.tgz"); s.Decision != "denied" || !strings.Contains(strings.Join(s.Reasons, ";"), "waived by minimist-accepted") ||
		strings.Contains(strings.Join(s.Reasons, ";"), "waived by lodash-until-upgrade") || pull("waived/1.0/app.tgz") == 200 {
		t.Fatal("the expired waiver still suppressed its finding", s.Decision, s.Reasons)
	}
	t.Logf("waiver expiry applied after %.1fs", time.Since(waived).Seconds())

	// When the feed's current snapshot ages beyond the feed's limit, content
	// it allowed is unassessed until a newer snapshot is imported. An hour
	// passes in the database: the snapshot's publication time moves back
	// past the 86400-second limit.
	// acme-app 1.0 is allowed through its VEX statement and minimist's waiver.
	for _, path := range []string{"acme-app/2.0/app.tgz", "acme-app/1.0/app.tgz"} {
		if code := pull(path); code != 200 {
			s := read(path)
			t.Fatal("content allowed by current intelligence was refused", path, code, s.Decision, s.Reasons)
		}
	}
	owner, err := pgx.Connect(context.Background(), p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	if _, err = owner.Exec(context.Background(), `UPDATE cratectl.intelligence_snapshots SET published_at=clock_timestamp()-interval '86401 seconds'
WHERE tenant=$1 AND feed='osv' AND version=(SELECT max(version) FROM cratectl.intelligence_snapshots WHERE tenant=$1 AND feed='osv')`, p.source.Tenant); err != nil {
		t.Fatal(err)
	}
	aged := time.Now()
	for deadline := aged.Add(60 * time.Second); time.Now().Before(deadline) && pull("acme-app/2.0/app.tgz") == 200; time.Sleep(500 * time.Millisecond) {
	}
	for _, path := range []string{"acme-app/2.0/app.tgz", "acme-app/1.0/app.tgz"} {
		if s := read(path); s.Decision != "unassessed" || !strings.Contains(strings.Join(s.Reasons, ";"), "beyond the feed's limit") || pull(path) == 200 {
			t.Fatal("content stayed allowed by stale intelligence", path, s.Decision, s.Reasons)
		}
	}
	if out := expect(200, reader, "GET", "/api/v1/intelligence/feeds/osv", nil); !strings.Contains(out, `"stale":true`) {
		t.Fatal("feed status", out)
	}
	t.Logf("staleness applied after %.1fs", time.Since(aged).Seconds())
	stopWorker()
	if workerErr != nil && !errors.Is(workerErr, context.Canceled) {
		t.Fatal("worker", workerErr)
	}

	// Each due scan was evaluated once: held scans at the end of their
	// period, never the one without an SBOM; the waiver's scans in one batch;
	// the stale feed's allowed scans in one batch.
	notices.Lock()
	defer notices.Unlock()
	seen := map[string]int{}
	for _, n := range released {
		seen[n.Job+" "+n.State]++
	}
	if seen["apps/later/1.0/later.tgz maturity_allowed"] != 1 {
		t.Fatal("maturity release notices", released)
	}
	waiverBatches, staleBatches := 0, 0
	for notice, count := range seen {
		switch {
		case count != 1 || strings.Contains(notice, "unscanned"):
			t.Fatal("a scan was evaluated again after its release, or without a maturity hold", notice, count)
		case strings.HasPrefix(notice, "apps/lodash-until-upgrade waiver_expired_"):
			waiverBatches++
		case strings.Contains(notice, " intelligence_stale_"):
			staleBatches++
		}
	}
	if waiverBatches != 1 || staleBatches != 1 {
		t.Fatal("scheduled evaluation notices", seen)
	}
	t.Logf("scheduled evaluations: %v", seen)

	// The release's evidence carries the archive's scan as re-evaluated
	// since (unassessed on stale intelligence), its SBOM, and the journaled
	// events that recorded both.
	var evidence store.ReleaseEvidence
	if out := expect(200, reader, "GET", "/api/v1/releases/later/1.0/evidence", nil); json.Unmarshal([]byte(out), &evidence) != nil || len(evidence.Assessments) != 1 {
		t.Fatal("release evidence", out)
	}
	assessed := evidence.Assessments[0]
	if s := assessed.Scan; s == nil || s.Feed != "osv" || s.SnapshotVersion != 2 || s.Decision != "unassessed" || assessed.Decision != "unassessed" ||
		len(assessed.SBOMs) != 1 || assessed.SBOMs[0].DocumentSHA256 != crypt.Digest(rawFresh) {
		t.Fatal("the released archive's assessment", assessed)
	}
	kinds := map[string]int{}
	for _, e := range evidence.Events {
		var payload struct {
			Kind string `json:"kind"`
		}
		json.Unmarshal([]byte(e.Payload), &payload)
		kinds[payload.Kind]++
	}
	if kinds["release.created"] != 1 || kinds["artifact.scanned"] != 1 || kinds["artifact.sbom.attached"] != 1 {
		t.Fatal("the evidence's journal events", kinds)
	}

	// Operational health reports the stale feed, its snapshot's age and the
	// content it left unassessed (ADR 0196).
	if h, err := p.s.DB.OperationsHealth(context.Background()); err != nil || h.FeedsStale < 1 || h.FeedAgeSeconds < 86401 || h.ScansUnassessed < 2 {
		t.Fatal("operations health of a stale feed", err, h)
	}

	// The console shows the stale feed and a feed with no snapshot.
	var console struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                []string
		Feeds                 []string
		Status, Absent, Facts string
	}
	if err := json.Unmarshal(runBrowserScript(t, intelligenceBrowserScript, p.base, p.sourceOwner), &console); err != nil {
		t.Fatal(err)
	}
	t.Logf("console intelligence: %+v", console)
	if len(console.Feeds) != 2 || !strings.Contains(console.Feeds[1], "osv") || !strings.Contains(console.Feeds[1], "apps") ||
		!strings.Contains(console.Status, "Stale snapshot") || !strings.Contains(console.Facts, "Version 2") || !strings.Contains(console.Facts, "Stale") ||
		!strings.Contains(console.Status, "npm") || !strings.Contains(console.Status, "osv/v2/npm/all.zip") || !strings.Contains(console.Absent, "No current snapshot") {
		t.Fatal("console intelligence", console)
	}
	if len(console.Errors) != 0 || len(console.Axe) != 2 {
		t.Fatal("browser state", console.Errors, console.Axe)
	}
	for _, a := range console.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
}

// The browser half of the intelligence check: stock Chromium, as an
// administrator, reads the feeds the repositories' policies name, a stale
// feed's snapshot and a feed without one.
const intelligenceBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
let step = 'start';
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  const axe = async state => { step = 'axe ' + state; const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Intelligence', exact: true}).click();
  const feeds = page.getByRole('region', {name: 'Feeds in use'});
  await feeds.waitFor();
  out.feeds = await feeds.getByRole('row').allInnerTexts();
  step = 'osv';
  await page.getByRole('button', {name: 'Show feed osv'}).click();
  const panel = name => page.locator('section.panel').filter({has: page.getByRole('heading', {name: 'Feed · ' + name, exact: true})});
  await panel('osv').getByRole('region', {name: 'Snapshot archives'}).waitFor();
  out.status = await panel('osv').innerText();
  out.facts = await panel('osv').locator('dl').innerText();
  await axe('a stale feed');
  step = 'absent';
  await page.getByLabel('Look up a feed by name').fill('absent');
  await page.getByRole('button', {name: 'Show feed status'}).click();
  await panel('absent').getByRole('alert').waitFor();
  out.absent = await panel('absent').innerText();
  await axe('a feed without a snapshot');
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
