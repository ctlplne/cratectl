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
	"ctlplne.dev/cratectl/internal/vcs"
)

// A release travels to a disconnected destination as a signed bundle. Stock
// curl downloads the bundle resumably under the source's bandwidth limit; the
// bundle document is signed outside cratectl with stock OpenSSL; the
// destination's cratectl CLI verifies the signature and every digest offline
// and publishes the files, refusing tampered bundles and untrusted keys; the
// source accepts only an exact receipt; later rollout waves wait for earlier
// acknowledgments; and a withdrawn distribution's bundle is no longer served.
// A reader cannot open, acknowledge or withdraw a distribution, another
// tenant finds no release of the name, and a release file denied after the
// release was recorded withholds the bundle until the denial is lifted.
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
	// Permission: a reader cannot open, acknowledge or withdraw a
	// distribution.
	reader := provisionReader(t, p, "dist-reader")
	for n, request := range []struct{ path, body string }{
		{"/api/v1/releases/app/1.0/distributions", `{"destination": "site-c", "wave": 1}`},
		{"/api/v1/releases/app/1.0/distributions/site-a/acknowledgment", `{}`},
		{"/api/v1/releases/app/1.0/distributions/site-a/withdraw", `{"reason": "not the reader's to withdraw"}`},
	} {
		if w := mavenHTTP(t, p.s, reader, "POST", request.path, request.body, "Idempotency-Key", "dist-reader-"+strconv.Itoa(n)); w.Code != 403 {
			t.Fatal("a reader changed a distribution", request.path, w.Code, w.Body.String())
		}
	}
	// Tenancy: another tenant's administrator finds no release of the name.
	elsewhere, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), p.ownerDSN, "dist-elsewhere", "elsewhere-admin", "admin", elsewhere, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"bundle-document", "bundle?destination=site-a", "distributions"} {
		if w := mavenHTTP(t, p.s, elsewhere, "GET", "/api/v1/releases/app/1.0/"+route, ""); w.Code != 404 {
			t.Fatal("another tenant reached this tenant's release", route, w.Code, w.Body.String())
		}
	}
	// Policy: a file denied after the release was recorded withholds the
	// whole bundle, which is an export, until the denial is lifted
	// (DEFECT.0212).
	p.deny("builds", "app/1.0/notes.txt", crypt.Digest([]byte("release notes\n")))
	if code := run(true, curl, "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header(p.sourceOwner), api+"bundle?destination=site-a"); code != "409" {
		t.Fatal("a bundle carried a denied file", code)
	}
	pairDecide(t, p, "builds", "app/1.0/notes.txt", "allowed")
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
	if installations {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/site-a/acknowledgment", string(receipt), "Idempotency-Key", "ack-real"); w.Code != 200 {
			t.Fatal("acknowledge", w.Code, w.Body.String())
		}
		distribute("site-b", 2, 201)
		// Withdrawal stops serving the bundle.
		if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/app/1.0/distributions/site-b/withdraw", `{"reason": "regression found in 1.0"}`, "Idempotency-Key", "withdraw-b"); w.Code != 200 {
			t.Fatal("withdraw", w.Code, w.Body.String())
		}
	} else {
		// In the console: the receipt file acknowledges site-a, wave 2
		// opens for site-b, and site-b is withdrawn.
		var seen struct {
			Axe []struct {
				State      string   `json:"state"`
				Violations []string `json:"violations"`
			} `json:"axe"`
			Errors        []string
			Before, After []string
		}
		if err := json.Unmarshal(runBrowserScript(t, distributionBrowserScript, p.base, p.sourceOwner, path("receipt.json")), &seen); err != nil {
			t.Fatal(err)
		}
		t.Logf("console distribution: %+v", seen)
		lower := func(rows []string) string { return strings.ToLower(strings.Join(rows, "\n")) }
		if len(seen.Before) != 2 || !strings.Contains(lower(seen.Before), "site-a") || !strings.Contains(lower(seen.Before), "pending") ||
			len(seen.After) != 3 || !strings.Contains(lower(seen.After[1:2]), "site-a") || !strings.Contains(lower(seen.After[1:2]), "acknowledged") ||
			!strings.Contains(lower(seen.After[2:]), "site-b") || !strings.Contains(lower(seen.After[2:]), "withdrawn") {
			t.Fatal("console distributions", seen.Before, seen.After)
		}
		if len(seen.Errors) != 0 || len(seen.Axe) != 2 {
			t.Fatal("browser state", seen.Errors, seen.Axe)
		}
		for _, a := range seen.Axe {
			if len(a.Violations) != 0 {
				t.Fatal("accessibility", a.State, a.Violations)
			}
		}
	}
	if code := run(true, curl, "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@"+header(p.sourceOwner), api+"bundle?destination=site-b"); code != "410" {
		t.Fatal("a withdrawn bundle was served", code)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/releases/app/1.0/distributions", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"destination":"site-a","wave":1,"state":"acknowledged"`) || !strings.Contains(w.Body.String(), `"destination":"site-b","wave":2,"state":"withdrawn"`) {
		t.Fatal("distribution states", w.Body.String())
	}
}

// distributionSite signs, downloads and imports release bundles with stock
// curl and OpenSSL and the candidate CLI, between a replication pair's
// source and its replica as the destination.
type distributionSite struct {
	t                  *testing.T
	p                  *replicationPair
	curl, openssl, cli string
	private            string
}

func newDistributionSite(t *testing.T, p *replicationPair) *distributionSite {
	t.Helper()
	d := &distributionSite{t: t, p: p, private: t.TempDir()}
	var err error
	if d.curl, err = exec.LookPath("curl"); err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	if d.openssl, err = exec.LookPath("openssl"); err != nil {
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
	d.cli = filepath.Join(binaries, "cratectl")
	d.run(true, d.openssl, "genpkey", "-algorithm", "ED25519", "-out", d.path("signer.pem"))
	d.run(true, d.openssl, "pkey", "-in", d.path("signer.pem"), "-pubout", "-out", d.path("signer.pub"))
	os.WriteFile(d.path("site.token"), []byte(p.replicaAdmin), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": p.rbase, "token_file": d.path("site.token")})
	os.WriteFile(d.path("site.json"), config, 0600)
	os.WriteFile(d.path("source.header"), []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600)
	return d
}

func (d *distributionSite) path(name string) string { return filepath.Join(d.private, name) }

func (d *distributionSite) run(want bool, program string, args ...string) string {
	d.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(program, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + d.private}, &out, &out
	err := cmd.Run()
	if (err == nil) != want {
		d.t.Fatal(filepath.Base(program), args, err, out.String())
	}
	return out.String()
}

// sign signs the release's bundle document outside cratectl and attaches
// the DSSE envelope, returning the document.
func (d *distributionSite) sign(name, version string) string {
	d.t.Helper()
	api := d.p.base + "/api/v1/releases/" + name + "/" + version + "/"
	document := d.run(true, d.curl, "--silent", "--fail", "--header", "@"+d.path("source.header"), api+"bundle-document")
	pae := "DSSEv1 " + strconv.Itoa(len(store.ReleaseBundlePayloadType)) + " " + store.ReleaseBundlePayloadType + " " + strconv.Itoa(len(document)) + " " + document
	os.WriteFile(d.path("pae"), []byte(pae), 0600)
	signature := d.run(true, d.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", d.path("signer.pem"), "-in", d.path("pae"))
	envelope, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString([]byte(document)), "payloadType": store.ReleaseBundlePayloadType,
		"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte(signature))}}})
	if w := mavenHTTP(d.t, d.p.s, d.p.sourceOwner, "PUT", "/api/v1/releases/"+name+"/"+version+"/bundle-signature", string(envelope), "Idempotency-Key", "sign-"+name+version); w.Code != 200 {
		d.t.Fatal("attach signature", len(envelope), w.Code, w.Body.String())
	}
	return document
}

// download distributes the release to destination in wave 1 and downloads
// its bundle with stock curl.
func (d *distributionSite) download(name, version, destination string) string {
	d.t.Helper()
	body := `{"destination": "` + destination + `", "wave": 1}`
	if w := mavenHTTP(d.t, d.p.s, d.p.sourceOwner, "POST", "/api/v1/releases/"+name+"/"+version+"/distributions", body, "Idempotency-Key", "dist-"+name+version+destination); w.Code != 201 {
		d.t.Fatal("distribute", destination, w.Code, w.Body.String())
	}
	bundle := d.path(name + "-" + version + "-" + destination + ".tar")
	d.run(true, d.curl, "--silent", "--fail", "--header", "@"+d.path("source.header"), "--output", bundle,
		d.p.base+"/api/v1/releases/"+name+"/"+version+"/bundle?destination="+destination)
	return bundle
}

// importBundle runs the candidate CLI's offline import at the destination.
func (d *distributionSite) importBundle(want bool, bundle, destination, receipt string, maps ...string) string {
	d.t.Helper()
	args := []string{"dist-import", "--bundle", bundle, "--trusted-key", d.path("signer.pub"), "--config", d.path("site.json"), "--destination", destination, "--receipt", receipt}
	for _, m := range maps {
		args = append(args, "--map", m)
	}
	return d.run(want, d.cli, args...)
}

// The largest release travels as one signed bundle: its document, at the
// release limit of 1000 files with paths long enough that the document, its
// signature envelope and the receipt each exceed 1 MiB, is signed outside
// cratectl, imported offline at a separate installation and acknowledged by
// an exact receipt (DEFECT.0206).
func TestReleaseDistributionCarriesTheLargestRelease(t *testing.T) {
	p, done := newReplicationPairOn(t, "site-large-tenant", false, true)
	defer done()
	d := newDistributionSite(t, p)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "site-apps", Format: "generic", Mode: "hosted", Access: "tenant"})
	directory := "app/2.0/" + strings.Repeat("a-long-directory-name-in-the-largest-release-0000/", 19)
	component := func(n int) string { return directory + "component-" + strconv.Itoa(n) + ".tar" }
	entries := make([]map[string]string, 0, store.MaxReleaseArtifacts)
	for n := range store.MaxReleaseArtifacts {
		name := component(n)
		mavenPut(t, p.s, p.sourceOwner, "builds", name, "component "+strconv.Itoa(n)+"\n")
		entries = append(entries, map[string]string{"repository": "builds", "path": name})
	}
	request, _ := json.Marshal(map[string]any{"name": "large", "version": "2.0", "artifacts": entries})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases", string(request), "Idempotency-Key", "large-release"); w.Code != 201 {
		t.Fatal("release", w.Code, w.Body.String())
	}
	document := d.sign("large", "2.0")
	if len(document) <= 1<<20 || !strings.Contains(document, store.ReleaseBundleFormat) {
		t.Fatal("the bundle document is not a v1 document over 1 MiB", len(document))
	}
	bundle := d.download("large", "2.0", "site-large")
	out := d.importBundle(true, bundle, "site-large", d.path("receipt.json"), "builds=site-apps")
	if !strings.Contains(out, `"imported":1000`) {
		t.Fatal("import", out)
	}
	for _, n := range []int{0, 499, 999} {
		name := component(n)
		if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/r/site-apps/"+name, ""); w.Code != 200 || w.Body.String() != "component "+strconv.Itoa(n)+"\n" {
			t.Fatal("imported bytes", name, w.Code)
		}
	}
	receipt, _ := os.ReadFile(d.path("receipt.json"))
	if len(receipt) <= 1<<20 {
		t.Fatal("the receipt does not exceed 1 MiB", len(receipt))
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/large/2.0/distributions/site-large/acknowledgment", string(receipt), "Idempotency-Key", "ack-large"); w.Code != 200 {
		t.Fatal("acknowledge", w.Code, w.Body.String())
	}
}

// bundleEntry is where a bundle archive entry's content lies.
type bundleEntry struct{ offset, size int }

// bundleEntries walks a tar archive's headers to find each entry's content.
func bundleEntries(t *testing.T, archive []byte) map[string]bundleEntry {
	t.Helper()
	out := map[string]bundleEntry{}
	for offset := 0; offset+512 <= len(archive); {
		header := archive[offset : offset+512]
		if bytes.Count(header, []byte{0}) == 512 {
			return out
		}
		size, err := strconv.ParseInt(strings.Trim(string(header[124:136]), "\x00 "), 8, 64)
		if err != nil {
			t.Fatal("bundle header", offset, err)
		}
		out[strings.TrimRight(string(header[:100]), "\x00")] = bundleEntry{offset + 512, int(size)}
		offset += 512 + (int(size)+511)/512*512
	}
	t.Fatal("the bundle has no end")
	return nil
}

// A release's VCS tag travels in its bundle with every object it reaches
// (ADR 0186). Stock git pushes a tagged history to the source; the bundle
// document is signed outside cratectl; the candidate CLI imports the bundle
// at a separate installation through that installation's receive-pack, and
// stock git clones the tag from it with its history. A tampered closure
// listing or object is refused before anything is published, and importing
// the bundle again changes nothing.
func TestReleaseDistributionCarriesVCSTagsWithStockGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "site-vcs-tenant", false, true)
	defer done()
	d := newDistributionSite(t, p)
	const name = "team/project"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "vcs-builds", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "site-vcs", Format: store.VCSFormat, Mode: "hosted", Access: "tenant"})
	home := func(token string) string {
		h := t.TempDir()
		os.WriteFile(filepath.Join(h, ".netrc"), []byte("machine 127.0.0.1 login git password "+token+"\n"), 0600)
		return h
	}
	run := func(home, dir string, want bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "credential.helper=", "-c", "commit.gpgsign=false",
			"-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatal("git", args, err, string(out))
		}
		return string(out)
	}
	builder, work := home(p.sourceOwner), t.TempDir()
	run(builder, work, true, "init", "-q")
	// Two commits of many small files, the second rewriting most of the first.
	var stream strings.Builder
	mark := 0
	commitFiles := func(count int, prefix, message string) {
		files := []string{}
		for n := range count {
			mark++
			body := prefix + " " + strconv.Itoa(n) + "\n"
			stream.WriteString("blob\nmark :" + strconv.Itoa(mark) + "\ndata " + strconv.Itoa(len(body)) + "\n" + body + "\n")
			files = append(files, "M 100644 :"+strconv.Itoa(mark)+" data/"+strconv.Itoa(n%20)+"/"+strconv.Itoa(n)+".txt\n")
		}
		stream.WriteString("commit refs/heads/main\nauthor Test <test@example.invalid> 1767225600 +0000\ncommitter Test <test@example.invalid> 1767225600 +0000\n")
		stream.WriteString("data " + strconv.Itoa(len(message)) + "\n" + message + "\n" + strings.Join(files, "") + "\n")
	}
	commitFiles(600, "first", "first")
	commitFiles(500, "second", "second")
	importer := exec.Command(git, "fast-import", "--quiet")
	importer.Dir, importer.Stdin = work, strings.NewReader(stream.String())
	importer.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + builder, "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := importer.CombinedOutput(); err != nil {
		t.Fatal("git fast-import", err, string(out))
	}
	run(builder, work, true, "tag", "-a", "v1.0.0", "-m", "Release 1.0.0", "main")
	all := strings.Fields(run(builder, work, true, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
	commit := strings.TrimSpace(run(builder, work, true, "rev-parse", "v1.0.0^{commit}"))
	tagObject := strings.TrimSpace(run(builder, work, true, "rev-parse", "v1.0.0"))
	run(builder, work, true, "push", p.base+"/vcs/vcs-builds/"+name+".git", "v1.0.0")
	request, _ := json.Marshal(map[string]any{"name": "project", "version": "1.0.0", "artifacts": []map[string]string{{"repository": "vcs-builds", "path": vcs.TagPath(name, "v1.0.0")}}})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases", string(request), "Idempotency-Key", "vcs-release"); w.Code != 201 {
		t.Fatal("release", w.Code, w.Body.String())
	}
	document := d.sign("project", "1.0.0")
	if !strings.Contains(document, store.ReleaseBundleFormatV2) || !strings.Contains(document, `"closure":{"objects":`+strconv.Itoa(len(all))) {
		t.Fatal("the bundle document does not record the tag's closure", len(all), document)
	}
	bundle := d.download("project", "1.0.0", "site-vcs")
	archive, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	entries := bundleEntries(t, archive)
	listing, ok := entries["closures/0"]
	if !ok {
		t.Fatal("the bundle has no closure listing", entries)
	}
	lines := strings.Split(strings.TrimSpace(string(archive[listing.offset:listing.offset+listing.size])), "\n")
	_, digest, _ := strings.Cut(lines[len(lines)/2], " ")
	object, ok := entries["files/"+digest]
	if len(lines) != len(all) || !ok {
		t.Fatal("the bundle does not carry the closure's objects", len(lines), len(all))
	}
	mapping := "vcs-builds=site-vcs"
	tamper := func(label string, offset int) string {
		damaged := bytes.Clone(archive)
		damaged[offset] ^= 0x01
		path := d.path(label + ".tar")
		os.WriteFile(path, damaged, 0600)
		return path
	}
	if out := d.importBundle(false, tamper("listing", listing.offset), "site-vcs", d.path("r-listing.json"), mapping); !strings.Contains(out, "differs from its signed record") {
		t.Fatal("a tampered closure listing", out)
	}
	if out := d.importBundle(false, tamper("object", object.offset+object.size/2), "site-vcs", d.path("r-object.json"), mapping); !strings.Contains(out, "does not match its signed digest") {
		t.Fatal("a tampered closure object", out)
	}
	if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/vcs/site-vcs/"+name+".git/info/refs", ""); strings.Contains(w.Body.String(), "v1.0.0") {
		t.Fatal("a refused import published the tag", w.Code, w.Body.String())
	}
	if out := d.importBundle(true, bundle, "site-vcs", d.path("receipt.json"), mapping); !strings.Contains(out, `"imported":1`) {
		t.Fatal("import", out)
	}
	// Stock git clones the imported tag, with its history, from the
	// destination.
	reader, clone := home(p.replicaAdmin), filepath.Join(t.TempDir(), "clone")
	run(reader, t.TempDir(), true, "clone", "-q", "--branch", "v1.0.0", p.rbase+"/vcs/site-vcs/"+name+".git", clone)
	run(reader, clone, true, "fsck", "--strict", "--no-dangling")
	if got := strings.TrimSpace(run(reader, clone, true, "rev-parse", "HEAD")); got != commit {
		t.Fatal("the destination's tag names another commit", got, commit)
	}
	if got := strings.TrimSpace(run(reader, clone, true, "rev-parse", "v1.0.0")); got != tagObject {
		t.Fatal("the destination's tag object differs", got, tagObject)
	}
	if got := strings.TrimSpace(run(reader, clone, true, "rev-list", "--count", "HEAD")); got != "2" {
		t.Fatal("the destination's tag lost its history", got)
	}
	if body, err := os.ReadFile(filepath.Join(clone, "data", "7", "547.txt")); err != nil || string(body) != "first 547\n" {
		t.Fatal("the destination's tree differs", err, string(body))
	}
	// Importing again changes nothing; the source accepts the receipt.
	d.importBundle(true, bundle, "site-vcs", d.path("receipt-again.json"), mapping)
	receipt, _ := os.ReadFile(d.path("receipt.json"))
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases/project/1.0.0/distributions/site-vcs/acknowledgment", string(receipt), "Idempotency-Key", "ack-vcs"); w.Code != 200 {
		t.Fatal("acknowledge", w.Code, w.Body.String())
	}
}

// The browser half of the distribution journey: stock Chromium, as the
// source's administrator, records a destination's acknowledgment from its
// receipt file, opens the next wave and withdraws it.
const distributionBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin, receipt] = process.argv.slice(2);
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
  await page.getByRole('link', {name: 'Releases', exact: true}).click();
  await page.getByLabel('Release name', {exact: true}).fill('app');
  await page.getByLabel('Release version', {exact: true}).fill('1.0');
  await page.getByRole('button', {name: 'Find release'}).click();
  const table = page.getByRole('region', {name: 'Release distributions'});
  const row = destination => table.getByRole('row').filter({hasText: destination});
  await table.waitFor();
  out.before = await table.getByRole('row').allInnerTexts();
  await axe('pending distribution');
  const dialog = page.getByRole('dialog');
  step = 'acknowledge';
  await page.getByRole('button', {name: 'Record acknowledgment from site-a'}).click();
  await dialog.getByLabel('Import receipt from site-a').setInputFiles(receipt);
  await dialog.getByRole('button', {name: 'Record acknowledgment'}).click();
  await dialog.waitFor({state: 'detached'});
  await row('site-a').getByText('acknowledged', {exact: false}).waitFor();
  step = 'open';
  await page.getByRole('button', {name: 'Open a distribution'}).click();
  await dialog.getByLabel('Destination', {exact: true}).fill('site-b');
  await dialog.getByLabel('Wave', {exact: true}).fill('2');
  await dialog.getByRole('button', {name: 'Open distribution'}).click();
  await dialog.waitFor({state: 'detached'});
  await row('site-b').waitFor();
  step = 'withdraw';
  await page.getByRole('button', {name: 'Withdraw the distribution to site-b'}).click();
  await dialog.getByLabel('Reason for withdrawing from site-b').fill('regression found in 1.0');
  await dialog.getByRole('button', {name: 'Withdraw', exact: true}).click();
  await dialog.waitFor({state: 'detached'});
  await row('site-b').getByText('withdrawn', {exact: false}).waitFor();
  out.after = await table.getByRole('row').allInnerTexts();
  await axe('acknowledged and withdrawn');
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
