//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock curl exports a promoted release's evidence and downloads its bytes;
// the journal is exported and its checkpoint signed outside cratectl with
// stock OpenSSL; the cratectl CLI then verifies the evidence offline. Changed
// manifests, events or bytes, an unrelated key and a missing signature fail.
func TestReleaseEvidenceVerifiesOfflineWithCurlAndOpenSSL(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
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
	p, done := newReplicationPair(t, "evidence-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "prod-repo", Format: "generic", Mode: "hosted", Access: "tenant"})
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	builder, qa := provision("evidence-builder", "writer"), provision("evidence-qa", "writer")
	private := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	calls := 0
	call := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := write("h"+strconv.Itoa(calls), []byte("Authorization: Bearer "+token+"\nIdempotency-Key: evidence-"+strconv.Itoa(calls)+"\n"))
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data-binary", "@"+write("b"+strconv.Itoa(calls), []byte(body)))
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
	expect := func(want int, token, method, target, body string) string {
		t.Helper()
		code, out := call(token, method, target, body)
		if code != want {
			t.Fatal(method, target, code, out)
		}
		return out
	}
	expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"builds": "prod-repo"}}`)
	files := map[string]string{"app/2.0/app.tar": "app 2.0 bytes\n", "app/2.0/app.sbom.json": "{\"bomFormat\": \"CycloneDX\"}\n"}
	for path, body := range files {
		mavenPut(t, p.s, builder, "builds", path, body)
	}
	expect(201, builder, "PUT", "/api/v1/builds", `{"name": "app", "number": "200", "vcs": [{"revision": "9c1d2e3"}], "modules": [{"id": "app:2.0", "artifacts": [{"name": "app.tar", "sha256": "`+crypt.Digest([]byte(files["app/2.0/app.tar"]))+`"}]}]}`)
	expect(201, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "2.0", "artifacts": [{"repository": "builds", "path": "app/2.0/app.tar"}, {"repository": "builds", "path": "app/2.0/app.sbom.json"}]}`)
	expect(200, qa, "POST", "/api/v1/releases/app/2.0/approvals", `{"stage": "prod", "decision": "approve", "reason": "release review"}`)
	expect(200, builder, "POST", "/api/v1/releases/app/2.0/promote", `{"stage": "prod"}`)
	// The released archive's SBOM and VEX document travel with the evidence.
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"left-pad","version":"1.3.0","purl":"pkg:npm/left-pad@1.3.0"}]}`
	vex := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example.test/vex/2","author":"acme security","timestamp":"2026-12-18T00:00:00Z","version":1,` +
		`"statements":[{"vulnerability":{"name":"CVE-2099-0007"},"products":[{"@id":"pkg:npm/left-pad@1.3.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`
	expect(201, builder, "PUT", "/api/v1/repositories/builds/sbom?path=app/2.0/app.tar", sbom)
	// Later statements about the archive, and nightly builds of the same bytes,
	// do not push the evidence out.
	for n := range 70 {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/builds/vex?path=app/2.0/app.tar", strings.Replace(vex, "2026-12-18T00:00:00Z", fmt.Sprintf("2026-12-17T00:%02d:%02dZ", n/60, n%60), 1)); w.Code != 200 {
			t.Fatal("an earlier statement", w.Code, w.Body.String())
		}
	}
	for n := range store.MaxReleaseEvidenceBuilds + 10 {
		if w := mavenHTTP(t, p.s, builder, "PUT", "/api/v1/builds", `{"name": "app-nightly", "number": "`+strconv.Itoa(n)+`", "modules": [{"id": "app:2.0", "artifacts": [{"name": "app.tar", "sha256": "`+crypt.Digest([]byte(files["app/2.0/app.tar"]))+`"}]}]}`); w.Code != 201 {
			t.Fatal("a nightly build", w.Code, w.Body.String())
		}
	}
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/builds/vex?path=app/2.0/app.tar", vex)
	evidence := expect(200, qa, "GET", "/api/v1/releases/app/2.0/evidence", "")
	var exported store.ReleaseEvidence
	if json.Unmarshal([]byte(evidence), &exported) != nil || len(exported.Assessments) != 2 || len(exported.Attestations) != 0 {
		t.Fatal("evidence assessments", evidence)
	}
	if len(exported.Builds) != store.MaxReleaseEvidenceBuilds || exported.BuildsOmitted != 11 || exported.Builds[0].Number != strconv.Itoa(store.MaxReleaseEvidenceBuilds+9) {
		t.Fatal("the newest builds", len(exported.Builds), exported.BuildsOmitted, exported.Builds[0].Number)
	}
	for _, a := range exported.Assessments {
		if a.Path != "app/2.0/app.tar" {
			continue
		}
		if len(a.SBOMs) != 1 || a.SBOMs[0].DocumentSHA256 != crypt.Digest([]byte(sbom)) || a.SBOMs[0].Entries != 1 ||
			a.VEX == nil || a.VEX.DocumentSHA256 != crypt.Digest([]byte(vex)) || a.VEX.Entries != 1 {
			t.Fatal("the archive's assessment", a)
		}
	}
	evidencePath := write("evidence.json", []byte(evidence))
	// A release of 130 files with an SBOM and a VEX document each.
	parts := []string{}
	for n := range 130 {
		path := fmt.Sprintf("many/1.0/part-%03d.bin", n)
		mavenPut(t, p.s, builder, "builds", path, "part "+strconv.Itoa(n))
		parts = append(parts, `{"repository": "builds", "path": "`+path+`"}`)
		for kind, document := range map[string]string{"sbom": sbom, "vex": vex} {
			if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/builds/"+kind+"?path="+path, document); w.Code >= 300 {
				t.Fatal(kind, path, w.Code, w.Body.String())
			}
		}
	}
	expect(201, builder, "POST", "/api/v1/releases", `{"name": "many", "version": "1.0", "artifacts": [`+strings.Join(parts, ",")+`]}`)
	manyPath := write("many.json", []byte(expect(200, qa, "GET", "/api/v1/releases/many/1.0/evidence", "")))
	for path := range files {
		code, body := call(qa, "GET", "/r/prod-repo/"+path, "")
		if code != 200 {
			t.Fatal("download", path, code)
		}
		write("artifacts/builds/"+path, []byte(body))
	}

	// Journal export and an external Ed25519 checkpoint signature.
	head, err := p.s.DB.JournalCheckpoint(ctx, p.source)
	if err != nil {
		t.Fatal(err)
	}
	var journal bytes.Buffer
	query := store.JournalRange{Through: head.Sequence, ThroughHash: head.Hash, Limit: 50}
	for {
		page, err := p.s.DB.JournalPage(ctx, p.source, query)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(&journal).Encode(page); err != nil {
			t.Fatal(err)
		}
		if !page.More {
			break
		}
		query.After, query.AfterHash = page.NextAfter, page.NextHash
	}
	statement, err := crypt.JournalCheckpointBytes(head)
	if err != nil {
		t.Fatal(err)
	}
	journalPath, statementPath := write("journal.jsonl", journal.Bytes()), write("checkpoint.json", statement)
	key, public, signature := filepath.Join(private, "signer.pem"), filepath.Join(private, "signer-public.pem"), filepath.Join(private, "checkpoint.sig")
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin"}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(program, args, err, out.String())
		}
		return out.String()
	}
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", key)
	run(true, openssl, "pkey", "-in", key, "-pubout", "-out", public)
	run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", statementPath, "-out", signature)
	other, otherPublic := filepath.Join(private, "other.pem"), filepath.Join(private, "other-public.pem")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", other)
	run(true, openssl, "pkey", "-in", other, "-pubout", "-out", otherPublic)
	for _, path := range []string{journalPath, statementPath, key, other} {
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(want bool, evidenceFile, keyFile string, extra ...string) string {
		t.Helper()
		args := []string{"release-verify", "--evidence", evidenceFile, "--journal-file", journalPath, "--journal-tenant", p.source.Tenant,
			"--journal-through", strconv.FormatInt(head.Sequence, 10), "--journal-through-hash", head.Hash}
		if keyFile != "" {
			args = append(args, "--checkpoint-file", statementPath, "--checkpoint-signature-file", signature, "--checkpoint-key-file", keyFile)
		}
		return run(want, cli, append(args, extra...)...)
	}
	if many := verify(true, manyPath, public); !strings.Contains(many, `"journal_events":261,`) {
		t.Fatal("the evidence of many files", many)
	}
	receipt := verify(true, evidencePath, public, "--artifacts", filepath.Join(private, "artifacts"))
	var result map[string]any
	if json.Unmarshal([]byte(receipt), &result) != nil || result["verified"] != true || result["checked_files"] != float64(2) || result["approvals"] != float64(1) || result["builds_included"] != float64(store.MaxReleaseEvidenceBuilds) || result["builds_omitted"] != float64(11) ||
		result["assessments"] != float64(2) || !strings.Contains(receipt, `"promoted_stages":["prod"]`) {
		t.Fatal("offline release verification", receipt)
	}
	// An assessment that no journaled event recorded fails verification, as
	// does dropping the event that recorded it.
	changedVEX := strings.Replace(evidence, crypt.Digest([]byte(vex)), crypt.Digest([]byte("another VEX document")), 1)
	verify(false, write("changed-vex.json", []byte(changedVEX)), public)
	dropped := exported
	dropped.Events = nil
	for _, e := range exported.Events {
		if !strings.Contains(e.Payload, `"artifact.sbom.attached"`) {
			dropped.Events = append(dropped.Events, e)
		}
	}
	withoutEvent, _ := json.Marshal(dropped)
	if len(dropped.Events) != len(exported.Events)-1 {
		t.Fatal("the evidence lacks the SBOM's journal event", evidence)
	}
	verify(false, write("dropped-event.json", withoutEvent), public)
	// Failures: an unrelated key, no signature, changed evidence, changed bytes.
	verify(false, evidencePath, otherPublic)
	verify(false, evidencePath, "")
	changedManifest := strings.Replace(evidence, crypt.Digest([]byte(files["app/2.0/app.tar"])), crypt.Digest([]byte("other bytes\n")), 1)
	verify(false, write("changed-manifest.json", []byte(changedManifest)), public)
	if strings.Count(evidence, `release review`) < 2 {
		t.Fatal("evidence lacks the approval and its journaled decision", evidence)
	}
	changedApproval := strings.Replace(evidence, `release review`, `rubber stamp`, 1)
	verify(false, write("changed-approval.json", []byte(changedApproval)), public)
	changedEvent := strings.ReplaceAll(evidence, `release review`, `rubber stamp`)
	verify(false, write("changed-event.json", []byte(changedEvent)), public)
	write("artifacts/builds/app/2.0/app.tar", []byte("tampered bytes\n"))
	verify(false, evidencePath, public, "--artifacts", filepath.Join(private, "artifacts"))
	// Another tenant cannot export this evidence.
	expect(404, p.replicaAdmin, "GET", "/api/v1/releases/app/2.0/evidence", "")
}
