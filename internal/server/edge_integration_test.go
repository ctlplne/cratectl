//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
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

// An edge installation (here, the replica tenant) is kept in step by the
// candidate cratectl edge-sync: an interrupted, bandwidth-limited bundle
// download resumes on the next pass; the bundle imports only under the
// trusted key and the source records the edge's exact receipt; a repeated
// pass changes nothing; a bundle signed by another key is refused and stays
// unacknowledged; and a withdrawal at the source retires the files on the
// edge so its clients can no longer fetch them.
func TestEdgeSyncKeepsAnEdgeInStep(t *testing.T) { edgeSyncJourney(t, false) }

// The same journey with the edge as a separate installation: its own
// server, database, object store and address, reaching the source over a
// bandwidth-limited link.
func TestAcrossInstallationsEdgeSyncKeepsAnEdgeInStep(t *testing.T) { edgeSyncJourney(t, true) }

func edgeSyncJourney(t *testing.T, installations bool) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock OpenSSL is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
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
	p, done := newReplicationPairOn(t, "edge-tenant", false, installations)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "edge-apps", Format: "generic", Mode: "hosted", Access: "tenant"})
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
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", path("signer.pem"))
	run(true, openssl, "pkey", "-in", path("signer.pem"), "-pubout", "-out", path("signer.pub"))
	run(true, openssl, "genpkey", "-algorithm", "ED25519", "-out", path("rogue.pem"))
	run(true, openssl, "pkey", "-in", path("rogue.pem"), "-pubout", "-out", path("rogue.pub"))
	payload := make([]byte, 200<<10)
	rand.New(rand.NewSource(11)).Read(payload)
	release := func(version string, files map[string]string, key string) {
		t.Helper()
		artifacts := []map[string]string{}
		for name, body := range files {
			mavenPut(t, p.s, p.sourceOwner, "builds", "app/"+version+"/"+name, body)
			artifacts = append(artifacts, map[string]string{"repository": "builds", "path": "app/" + version + "/" + name})
		}
		request, _ := json.Marshal(map[string]any{"name": "app", "version": version, "artifacts": artifacts})
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases", string(request), "Idempotency-Key", "edge-release-"+version); w.Code != 201 {
			t.Fatal("release", w.Code, w.Body.String())
		}
		document := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/releases/app/"+version+"/bundle-document", "").Body.String()
		pae := "DSSEv1 " + strconv.Itoa(len(store.ReleaseBundlePayloadType)) + " " + store.ReleaseBundlePayloadType + " " + strconv.Itoa(len(document)) + " " + document
		os.WriteFile(path("pae"), []byte(pae), 0600)
		signature := run(true, openssl, "pkeyutl", "-sign", "-rawin", "-inkey", path(key), "-in", path("pae"))
		envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString([]byte(document)), "payloadType": store.ReleaseBundlePayloadType,
			"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/releases/app/"+version+"/bundle-signature", string(envelope), "Idempotency-Key", "edge-sign-"+version); w.Code != 200 {
			t.Fatal("attach signature", w.Code, w.Body.String())
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/"+version+"/distributions", `{"destination": "edge-1", "wave": 1}`, "Idempotency-Key", "edge-dist-"+version); w.Code != 201 {
			t.Fatal("distribute", w.Code, w.Body.String())
		}
	}
	release("1.0", map[string]string{"app.tar": string(payload), "notes.txt": "edge release notes\n"}, "signer.pem")

	link, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "edge-link", "writer", link, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	client := func(name, base, token string) string {
		os.WriteFile(path(name+".token"), []byte(token), 0600)
		raw, _ := json.Marshal(map[string]any{"version": 1, "url": base, "token_file": path(name + ".token"), "ca_file": p.caFile})
		os.WriteFile(path(name+".json"), raw, 0600)
		return path(name + ".json")
	}
	sourceConfig, edgeConfig := client("source", p.base, link), client("edge", p.rbase, p.replicaAdmin)
	state := path("edge-state")
	sync := func(want bool, key, timeout string) string {
		return run(want, cli, "edge-sync", "--source-config", sourceConfig, "--config", edgeConfig, "--destination", "edge-1", "--trusted-key", path(key),
			"--state", state, "--map", "builds=edge-apps", "--timeout", timeout)
	}
	// An interrupted pass leaves a partial bundle that the next pass resumes.
	p.s.BundleBytesPerSecond.Store(64 << 10)
	sync(false, "signer.pub", "1500ms")
	partial, _ := filepath.Glob(filepath.Join(state, "*.tar"))
	if len(partial) != 1 {
		t.Fatal("no partial bundle was kept", partial)
	}
	if info, err := os.Stat(partial[0]); err != nil || info.Size() == 0 || info.Size() >= int64(len(payload)) {
		t.Fatal("partial bundle size", info, err)
	}
	p.s.BundleBytesPerSecond.Store(0)
	if out := sync(true, "signer.pub", "2m"); !strings.Contains(out, `"acknowledged":["app@1.0"]`) {
		t.Fatal("edge-sync", out)
	}
	if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/r/edge-apps/app/1.0/app.tar", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatal("the edge does not serve the release", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/releases/app/1.0/distributions", ""); !strings.Contains(w.Body.String(), `"destination":"edge-1","wave":1,"state":"acknowledged"`) {
		t.Fatal("the source did not record the edge's receipt", w.Body.String())
	}
	if out := sync(true, "signer.pub", "2m"); strings.Contains(out, "app@1.0") {
		t.Fatal("a repeated pass changed something", out)
	}
	// A bundle signed by another key is refused and stays unacknowledged.
	release("1.1", map[string]string{"notes.txt": "edge release 1.1\n"}, "rogue.pem")
	sync(false, "signer.pub", "2m")
	if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/r/edge-apps/app/1.1/notes.txt", ""); w.Code != 404 {
		t.Fatal("an untrusted bundle was imported", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/releases/app/1.1/distributions", ""); !strings.Contains(w.Body.String(), `"state":"pending"`) {
		t.Fatal("an untrusted bundle was acknowledged", w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.1/distributions/edge-1/withdraw", `{"reason": "signed by the wrong key"}`, "Idempotency-Key", "edge-withdraw-11"); w.Code != 200 {
		t.Fatal("withdraw 1.1", w.Code, w.Body.String())
	}
	// Withdrawal at the source retires the release on the edge.
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/edge-1/withdraw", `{"reason": "regression found in 1.0"}`, "Idempotency-Key", "edge-withdraw-10"); w.Code != 200 {
		t.Fatal("withdraw 1.0", w.Code, w.Body.String())
	}
	if out := sync(true, "signer.pub", "2m"); !strings.Contains(out, `"retired":["app@1.0"]`) {
		t.Fatal("edge-sync after withdrawal", out)
	}
	var code bytes.Buffer
	cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "Authorization: Bearer "+p.replicaReader, p.rbase+"/r/edge-apps/app/1.0/app.tar")
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &code
	cmd.Run()
	if code.String() == "200" {
		t.Fatal("the edge still serves a withdrawn release to stock curl")
	}
}
