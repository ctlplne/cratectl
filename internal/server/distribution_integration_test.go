//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/rand"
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

// A release travels to a disconnected destination as a signed bundle. Stock
// curl downloads the bundle resumably under the source's bandwidth limit; the
// bundle document is signed outside cratectl with stock OpenSSL; the
// destination's cratectl CLI verifies the signature and every digest offline
// and publishes the files, refusing tampered bundles and untrusted keys; the
// source accepts only an exact receipt; later rollout waves wait for earlier
// acknowledgments; and a withdrawn distribution's bundle is no longer served.
func TestReleaseDistributionToDisconnectedDestination(t *testing.T) {
	releaseDistributionJourney(t, false)
}

// The same journey with the destination as a separate installation: its own
// server, database, object store and address.
func TestAcrossInstallationsReleaseDistributionToDisconnectedDestination(t *testing.T) {
	releaseDistributionJourney(t, true)
}

func releaseDistributionJourney(t *testing.T, installations bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	p, done := newReplicationPairOn(t, "site-a-tenant", false, installations)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "site-apps", Format: "generic", Mode: "hosted", Access: "tenant"})
	payload := make([]byte, 160<<10)
	rand.New(rand.NewSource(7)).Read(payload)
	mavenPut(t, p.s, p.sourceOwner, "builds", "app/1.0/app.tar", string(payload))
	mavenPut(t, p.s, p.sourceOwner, "builds", "app/1.0/notes.txt", "release notes\n")
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar"}, {"repository": "builds", "path": "app/1.0/notes.txt"}]}`, "Idempotency-Key", "dist-release"); w.Code != 201 {
		t.Fatal("release", w.Code, w.Body.String())
	}
	private := t.TempDir()
	path := func(name string) string { return filepath.Join(private, name) }
	run := func(want bool, program string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal(filepath.Base(program), args, err, out.String())
		}
		return out.String()
	}
	header := func(token string) string {
		h := path("auth-" + token[:6])
		os.WriteFile(h, []byte("Authorization: Bearer "+token+"\n"), 0600)
		return h
	}
	api := p.base + "/api/v1/releases/app/1.0/"
	// Sign the bundle document outside cratectl.
	document := run(true, curl, "--silent", "--fail", "--header", "@"+header(p.sourceOwner), api+"bundle-document")
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", path("signer.pem"))
	run(true, openssl, "pkey", "-in", path("signer.pem"), "-pubout", "-out", path("signer.pub"))
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", path("rogue.pem"))
	run(true, openssl, "pkey", "-in", path("rogue.pem"), "-pubout", "-out", path("rogue.pub"))
	pae := "DSSEv1 " + strconv.Itoa(len(store.ReleaseBundlePayloadType)) + " " + store.ReleaseBundlePayloadType + " " + strconv.Itoa(len(document)) + " " + document
	os.WriteFile(path("pae"), []byte(pae), 0600)
	signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", path("signer.pem"), "-in", path("pae"))
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString([]byte(document)), "payloadType": store.ReleaseBundlePayloadType,
		"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/releases/app/1.0/bundle-signature", string(envelope), "Idempotency-Key", "dist-sign"); w.Code != 200 {
		t.Fatal("attach signature", w.Code, w.Body.String())
	}
	// Rollout: wave 2 waits for wave 1's acknowledgment.
	distribute := func(destination string, wave, want int) {
		t.Helper()
		body := `{"destination": "` + destination + `", "wave": ` + strconv.Itoa(wave) + `}`
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions", body, "Idempotency-Key", "dist-"+destination+strconv.Itoa(want)); w.Code != want {
			t.Fatal("distribute", destination, w.Code, w.Body.String())
		}
	}
	if code := run(true, curl, "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header(p.sourceOwner), api+"bundle?destination=site-a"); code != "404" {
		t.Fatal("a bundle was served without a distribution", code)
	}
	distribute("site-a", 1, 201)
	distribute("site-b", 2, 409)
	// A resumable download under the bandwidth limit.
	p.s.BundleBytesPerSecond.Store(64 << 10)
	bundleURL := api + "bundle?destination=site-a"
	run(true, curl, "--silent", "--fail", "--header", "@"+header(p.sourceOwner), "--range", "0-9999", "--output", path("partial.tar"), bundleURL)
	if info, _ := os.Stat(path("partial.tar")); info.Size() != 10000 {
		t.Fatal("partial download", info.Size())
	}
	started := time.Now()
	run(true, curl, "--silent", "--fail", "--header", "@"+header(p.sourceOwner), "--continue-at", "-", "--output", path("partial.tar"), bundleURL)
	elapsed := time.Since(started)
	run(true, curl, "--silent", "--fail", "--header", "@"+header(p.sourceOwner), "--output", path("full.tar"), bundleURL)
	resumed, _ := os.ReadFile(path("partial.tar"))
	full, _ := os.ReadFile(path("full.tar"))
	if !bytes.Equal(resumed, full) || len(full) < 160<<10 {
		t.Fatal("the resumed bundle differs from a full download", len(resumed), len(full))
	}
	if elapsed < time.Second {
		t.Fatal("the bandwidth limit did not apply", elapsed)
	}
	p.s.BundleBytesPerSecond.Store(0)
	// Import at the destination.
	os.WriteFile(path("site.token"), []byte(p.replicaAdmin), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.rbase, "token_file": path("site.token")})
	os.WriteFile(path("site.json"), config, 0600)
	importArgs := func(bundle, key, receipt string) []string {
		return []string{"dist-import", "--bundle", bundle, "--trusted-key", key, "--config", path("site.json"), "--destination", "site-a", "--map", "builds=site-apps", "--receipt", receipt}
	}
	tampered := bytes.Clone(full)
	tampered[len(tampered)-2048] ^= 0xff
	os.WriteFile(path("tampered.tar"), tampered, 0600)
	run(false, cli, importArgs(path("tampered.tar"), path("signer.pub"), path("r1.json"))...)
	run(false, cli, importArgs(path("full.tar"), path("rogue.pub"), path("r2.json"))...)
	if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/r/site-apps/app/1.0/notes.txt", ""); w.Code != 404 {
		t.Fatal("a refused import published files", w.Code)
	}
	out := run(true, cli, importArgs(path("full.tar"), path("signer.pub"), path("receipt.json"))...)
	if !strings.Contains(out, `"imported":2`) {
		t.Fatal("import", out)
	}
	if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/r/site-apps/app/1.0/app.tar", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatal("imported bytes", w.Code)
	}
	// The source accepts only an exact receipt.
	receipt, _ := os.ReadFile(path("receipt.json"))
	forged := strings.Replace(string(receipt), crypt.Digest([]byte("release notes\n")), crypt.Digest([]byte("other notes\n")), 1)
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/site-a/acknowledgment", forged, "Idempotency-Key", "ack-forged"); w.Code != 409 {
		t.Fatal("a forged receipt was accepted", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/site-a/acknowledgment", string(receipt), "Idempotency-Key", "ack-real"); w.Code != 200 {
		t.Fatal("acknowledge", w.Code, w.Body.String())
	}
	distribute("site-b", 2, 201)
	// Withdrawal stops serving the bundle.
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/site-b/withdraw", `{"reason": "regression found in 1.0"}`, "Idempotency-Key", "withdraw-b"); w.Code != 200 {
		t.Fatal("withdraw", w.Code, w.Body.String())
	}
	if code := run(true, curl, "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header(p.sourceOwner), api+"bundle?destination=site-b"); code != "410" {
		t.Fatal("a withdrawn bundle was served", code)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/releases/app/1.0/distributions", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"destination":"site-a","wave":1,"state":"acknowledged"`) || !strings.Contains(w.Body.String(), `"destination":"site-b","wave":2,"state":"withdrawn"`) {
		t.Fatal("distribution states", w.Body.String())
	}
}
