//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// With stock curl a builder records immutable releases of exact artifacts,
// other writers approve them stage by stage, and promotion copies the same
// bytes into each stage's repository, where curl downloads them. The creator
// cannot approve, corrupt stored bytes fail promotion (recorded), stages promote in order with their approval counts, a
// rejection or a newly denied artifact denies promotion (recorded), monitoring
// reports a current release at risk when policy changes, rollback returns a
// stage to an earlier promoted release, and another tenant sees nothing.
func TestReleasesPromoteApprovedBytesThroughStagesWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "releases-other")
	defer done()
	ctx := context.Background()
	// A blob root this test owns, so it can corrupt one stored object.
	blobRoot := t.TempDir()
	if p.s.Blobs, err = blob.New(blobRoot, 1<<20); err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "staging-repo", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "prod-repo", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "audited-repo", Format: "generic", Mode: "hosted", Access: "tenant"})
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
	builder, qa, lead, reader := provision("builder", "writer"), provision("qa", "writer"), provision("lead", "writer"), provision("release-reader", "reader")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string, upload ...string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: releases-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		if len(upload) == 1 {
			file := filepath.Join(private, "u"+strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(upload[0]), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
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
			t.Fatal(method, target, body, "got", code, "want", want, out)
		}
		return out
	}
	publish := func(version string) string {
		t.Helper()
		body := "app " + version + "\n"
		if code, out := call(builder, "PUT", "/r/builds/app/"+version+"/app.tar", "", body); code != 201 {
			t.Fatal("publish", version, code, out)
		}
		return crypt.Digest([]byte(body))
	}
	approve := func(token, version, stage, decision string) {
		t.Helper()
		expect(200, token, "POST", "/api/v1/releases/app/"+version+"/approvals", `{"stage": "`+stage+`", "decision": "`+decision+`", "reason": "checked"}`)
	}
	promote := func(token, version, stage string) (int, string) {
		return call(token, "POST", "/api/v1/releases/app/"+version+"/promote", `{"stage": "`+stage+`"}`)
	}

	// Stages: administrators only.
	expect(403, reader, "PUT", "/api/v1/release-stages/staging", `{"position": 1, "required_approvals": 1, "targets": {"builds": "staging-repo"}}`)
	expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/staging", `{"position": 1, "required_approvals": 1, "targets": {"builds": "staging-repo"}}`)
	expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 2, "required_approvals": 2, "targets": {"builds": "prod-repo"}}`)

	// An immutable manifest of exact digests.
	digest10 := publish("1.0")
	expect(403, reader, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar"}]}`)
	expect(409, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar", "digest": "`+strings.Repeat("0", 64)+`"}]}`)
	created := expect(201, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar", "digest": "`+digest10+`"}]}`)
	if !strings.Contains(created, digest10) || !strings.Contains(created, `"manifest_digest"`) {
		t.Fatal("release manifest", created)
	}
	expect(409, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "builds", "path": "app/1.0/app.tar"}]}`)

	// Separation of duties and stage order.
	expect(403, builder, "POST", "/api/v1/releases/app/1.0/approvals", `{"stage": "staging", "decision": "approve", "reason": "mine"}`)
	if code, _ := promote(builder, "1.0", "prod"); code != 409 {
		t.Fatal("promoted to prod before staging", code)
	}
	if code, out := promote(builder, "1.0", "staging"); code != 409 || !strings.Contains(out, "release_pending") {
		t.Fatal("promoted without approval", code, out)
	}
	approve(qa, "1.0", "staging", "approve")
	expect(403, reader, "POST", "/api/v1/releases/app/1.0/promote", `{"stage": "staging"}`)
	if code, out := promote(builder, "1.0", "staging"); code != 200 {
		t.Fatal("promote staging", code, out)
	}
	if code, body := call(reader, "GET", "/r/staging-repo/app/1.0/app.tar", ""); code != 200 || body != "app 1.0\n" {
		t.Fatal("promoted bytes at staging", code, body)
	}

	// A rejection denies promotion and the outcome is recorded.
	approve(qa, "1.0", "prod", "approve")
	approve(lead, "1.0", "prod", "reject")
	if code, out := promote(builder, "1.0", "prod"); code != 409 || !strings.Contains(out, "release_denied") {
		t.Fatal("promoted over a rejection", code, out)
	}
	if out := expect(200, reader, "GET", "/api/v1/releases/app/1.0", ""); !strings.Contains(out, `"stage":"prod","state":"denied"`) {
		t.Fatal("denied promotion not recorded", out)
	}
	approve(lead, "1.0", "prod", "approve")
	if code, out := promote(builder, "1.0", "prod"); code != 200 || !strings.Contains(out, `"stage":"prod","state":"promoted"`) {
		t.Fatal("promote prod", code, out)
	}
	if code, body := call(reader, "GET", "/r/prod-repo/app/1.0/app.tar", ""); code != 200 || body != "app 1.0\n" {
		t.Fatal("promoted bytes at prod", code, body)
	}

	// A second release becomes current in prod.
	digest11 := publish("1.1")
	expect(201, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.1", "artifacts": [{"repository": "builds", "path": "app/1.1/app.tar"}]}`)
	approve(qa, "1.1", "staging", "approve")
	if code, out := promote(lead, "1.1", "staging"); code != 200 {
		t.Fatal("1.1 staging", code, out)
	}
	approve(qa, "1.1", "prod", "approve")
	approve(lead, "1.1", "prod", "approve")
	if code, out := promote(lead, "1.1", "prod"); code != 200 {
		t.Fatal("1.1 prod", code, out)
	}
	status := func() map[string]any {
		var v map[string]any
		if json.Unmarshal([]byte(expect(200, reader, "GET", "/api/v1/releases/app/stages/prod", "")), &v) != nil {
			t.Fatal("status")
		}
		return v
	}
	if v := status(); v["version"] != "1.1" || v["state"] != "verified" {
		t.Fatal("current prod release", v)
	}
	// Monitoring: a later denial puts the current release at risk.
	p.deny("prod-repo", "app/1.1/app.tar", digest11)
	if v := status(); v["version"] != "1.1" || v["state"] != "at_risk" {
		t.Fatal("monitoring missed a denial", v)
	}
	// Rollback to an earlier promoted release, never to an unpromoted one.
	expect(404, lead, "POST", "/api/v1/releases/app/stages/prod/rollback", `{"version": "9.9"}`)
	expect(403, reader, "POST", "/api/v1/releases/app/stages/prod/rollback", `{"version": "1.0"}`)
	expect(200, lead, "POST", "/api/v1/releases/app/stages/prod/rollback", `{"version": "1.0"}`)
	if v := status(); v["version"] != "1.0" || v["state"] != "verified" {
		t.Fatal("rollback", v)
	}
	// Policy is re-checked at promotion: a source denial after recording denies it.
	digest12 := publish("1.2")
	expect(201, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.2", "artifacts": [{"repository": "builds", "path": "app/1.2/app.tar"}]}`)
	expect(409, lead, "POST", "/api/v1/releases/app/stages/prod/rollback", `{"version": "1.2"}`)
	approve(qa, "1.2", "staging", "approve")
	p.deny("builds", "app/1.2/app.tar", digest12)
	if code, out := promote(builder, "1.2", "staging"); code != 409 || !strings.Contains(out, "release_denied") {
		t.Fatal("promoted a denied artifact", code, out)
	}
	if code, _ := call(reader, "GET", "/r/staging-repo/app/1.2/app.tar", ""); code != 404 {
		t.Fatal("denied bytes reached staging", code)
	}
	// Corrupt stored bytes fail promotion, and the failure is recorded.
	digest13 := publish("1.3")
	expect(201, builder, "POST", "/api/v1/releases", `{"name": "app", "version": "1.3", "artifacts": [{"repository": "builds", "path": "app/1.3/app.tar"}]}`)
	approve(qa, "1.3", "staging", "approve")
	object := filepath.Join(blobRoot, p.source.Tenant, "sha256", digest13[:2], digest13)
	if err := os.Chmod(object, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(object, []byte("app 9.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out := promote(builder, "1.3", "staging"); code != 409 || !strings.Contains(out, "release_failed") {
		t.Fatal("promoted corrupt bytes", code, out)
	}
	if out := expect(200, reader, "GET", "/api/v1/releases/app/1.3", ""); !strings.Contains(out, `"stage":"staging","state":"failed"`) {
		t.Fatal("failed promotion not recorded", out)
	}
	// Evidence gates: a stage can require every artifact's bytes to be
	// allowed by review or scan, and produced by a recorded build.
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/release-stages/audited", `{"position": 3, "required_approvals": 0, "targets": {"builds": "audited-repo"}, "required_evidence": ["provenance"]}`); code < 400 {
		t.Fatal("an unknown evidence kind was accepted", code, out)
	}
	expect(200, p.sourceOwner, "PUT", "/api/v1/release-stages/audited", `{"position": 3, "required_approvals": 0, "targets": {"builds": "audited-repo"}, "required_evidence": ["assessment", "build"]}`)
	if out := expect(200, reader, "GET", "/api/v1/release-stages", ""); !strings.Contains(out, `"required_evidence":["assessment","build"]`) {
		t.Fatal("stage evidence", out)
	}
	if code, out := promote(builder, "1.0", "audited"); code != 409 || !strings.Contains(out, "release_pending") || !strings.Contains(out, "allowed assessment") {
		t.Fatal("promoted without an assessment", code, out)
	}
	expect(200, p.sourceOwner, "PUT", "/api/v1/repositories/builds/decisions", `{"path": "app/1.0/app.tar", "digest": "`+digest10+`", "decision": "allowed"}`)
	if code, out := promote(builder, "1.0", "audited"); code != 409 || !strings.Contains(out, "release_pending") || !strings.Contains(out, "recorded build") {
		t.Fatal("promoted without a recorded build", code, out)
	}
	expect(201, builder, "PUT", "/api/v1/builds", `{"name": "app", "number": "100", "vcs": [{"revision": "4b2a1c0"}], "modules": [{"id": "app:1.0", "artifacts": [{"name": "app.tar", "sha256": "`+digest10+`"}]}]}`)
	if code, out := promote(builder, "1.0", "audited"); code != 200 || !strings.Contains(out, `"stage":"audited","state":"promoted"`) {
		t.Fatal("promote with evidence", code, out)
	}
	if code, body := call(reader, "GET", "/r/audited-repo/app/1.0/app.tar", ""); code != 200 || body != "app 1.0\n" {
		t.Fatal("promoted bytes at audited", code, body)
	}
	// A denial of the bytes denies promotion under an assessment gate.
	approve(qa, "1.1", "audited", "approve")
	p.deny("builds", "app/1.1/app.tar", digest11)
	if code, out := promote(builder, "1.1", "audited"); code != 409 || !strings.Contains(out, "release_denied") {
		t.Fatal("promoted denied bytes under an assessment gate", code, out)
	}
	// Another tenant sees none of it.
	expect(404, p.replicaAdmin, "GET", "/api/v1/releases/app/1.0", "")
	if out := expect(200, p.replicaAdmin, "GET", "/api/v1/release-stages", ""); strings.Contains(out, "prod") {
		t.Fatal("another tenant listed stages", out)
	}
}

// A release of Python distributions: stock twine publishes a wheel to a
// hosted PyPI repository, a release names it, and promotion copies the wheel
// with its validated metadata to the stage's PyPI repository, whose index
// lists it, so stock pip installs and imports it from there. A denial of the
// source bytes after another release was recorded denies its promotion.
func TestReleasesPromotePythonDistributionsWithStockPip(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	venv := filepath.Join(root, ".cache/cratectl-clients-venv/bin")
	twine, pip, python := filepath.Join(venv, "twine"), filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	if found, err := exec.LookPath("twine"); err == nil {
		twine, venv = found, filepath.Dir(found)
		pip, python = filepath.Join(venv, "pip"), filepath.Join(venv, "python3")
	}
	if _, err := os.Stat(twine); err != nil {
		t.Fatal("stock twine and pip are required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "python-releases-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "py-builds", Format: "pypi", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "py-prod", Format: "pypi", Mode: "hosted", Access: "tenant"})
	ctx := context.Background()
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	builder, qa, reader := provision("py-builder", "writer"), provision("py-qa", "writer"), provision("py-reader", "reader")
	private := t.TempDir()
	env := []string{"PATH=" + venv + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	run := func(program string, args ...string) (string, error) {
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	name, raw := pythonWheel(t, "release_words", "1.0", "", "salutation = 'Hello from a promoted release'\n")
	wheel := filepath.Join(private, name)
	if err := os.WriteFile(wheel, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(twine, "upload", "--repository-url", p.base+"/pypi/py-builds/", "-u", "token", "-p", builder, wheel); err != nil {
		t.Fatal("twine upload", err, out)
	}
	call := func(token, method, target, body string) (int, string) {
		w := mavenHTTP(t, p.s, token, method, target, body, "Idempotency-Key", "py-release-"+strconv.FormatInt(time.Now().UnixNano(), 10))
		return w.Code, w.Body.String()
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"py-builds": "py-prod"}}`); code != 200 {
		t.Fatal("stage", code, out)
	}
	if code, out := call(builder, "POST", "/api/v1/releases", `{"name": "words", "version": "1.0", "artifacts": [{"repository": "py-builds", "path": "`+name+`"}]}`); code != 201 {
		t.Fatal("release", code, out)
	}
	if code, out := call(qa, "POST", "/api/v1/releases/words/1.0/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
		t.Fatal("approve", code, out)
	}
	install := func(target string) error {
		index, _ := url.Parse(p.base + "/pypi/py-prod/simple/")
		index.User = url.UserPassword("token", reader)
		out, err := run(pip, "install", "--no-cache-dir", "--target", filepath.Join(private, target), "--index-url", index.String(), "release-words==1.0")
		if err != nil {
			t.Log(out)
		}
		return err
	}
	if install("before") == nil {
		t.Fatal("installed from the stage repository before promotion")
	}
	if code, out := call(builder, "POST", "/api/v1/releases/words/1.0/promote", `{"stage": "prod"}`); code != 200 {
		t.Fatal("promote", code, out)
	}
	if err := install("after"); err != nil {
		t.Fatal("pip install of the promoted release", err)
	}
	check := exec.Command(python, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from release_words import salutation; print(salutation, end='')", filepath.Join(private, "after"))
	if said, err := check.Output(); err != nil || string(said) != "Hello from a promoted release" {
		t.Fatal("import", err, string(said))
	}
	// A denial of the source bytes after a release was recorded denies its
	// promotion; a release cannot be recorded from denied bytes at all.
	if code, out := call(builder, "POST", "/api/v1/releases", `{"name": "words", "version": "1.1", "artifacts": [{"repository": "py-builds", "path": "`+name+`"}]}`); code != 201 {
		t.Fatal("second release", code, out)
	}
	call(qa, "POST", "/api/v1/releases/words/1.1/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`)
	p.deny("py-builds", name, crypt.Digest(raw))
	if code, out := call(builder, "POST", "/api/v1/releases/words/1.1/promote", `{"stage": "prod"}`); code != 409 || !strings.Contains(out, "release_denied") {
		t.Fatal("promoted denied Python bytes", code, out)
	}
	if code, out := call(builder, "POST", "/api/v1/releases", `{"name": "words", "version": "1.2", "artifacts": [{"repository": "py-builds", "path": "`+name+`"}]}`); code != 403 {
		t.Fatal("recorded a release of denied bytes", code, out)
	}
}

// A release of npm packages: stock npm publishes two versions to a hosted
// npm repository. Promoting a release copies its tarball and metadata to
// the stage's npm repository and points the package's latest dist-tag at
// it, so a stock npm install without a version gets the stage's current
// release. A later release moves latest forward, and rolling back moves it
// back.
func TestReleasesPromoteNPMPackagesWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "npm-releases-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "npm-builds", Format: "npm", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "npm-prod", Format: "npm", Mode: "hosted", Access: "tenant"})
	ctx := context.Background()
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	builder, qa, reader := provision("npm-builder", "writer"), provision("npm-qa", "writer"), provision("npm-reader", "reader")
	private := t.TempDir()
	runs := 0
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		registry := p.base + "/npm/" + repo + "/"
		rc := filepath.Join(home, ".npmrc")
		if os.MkdirAll(home, 0700) != nil || os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+token+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600) != nil {
			t.Fatal("npm home")
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, append(args, "--userconfig", rc, "--cache", filepath.Join(home, "cache"))...)
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		dir := filepath.Join(private, "src", version)
		manifest, _ := json.Marshal(map[string]any{"name": "release-words", "version": version, "main": "index.js", "license": "MIT", "description": "cratectl release fixture"})
		if os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), manifest, 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "index.js"), []byte("module.exports = '"+version+"';\n"), 0600) != nil {
			t.Fatal("package source")
		}
		if out, err := run(builder, "npm-builds", dir, "publish"); err != nil {
			t.Fatal("npm publish", version, err, out)
		}
	}
	installs := 0
	installed := func() (string, error) {
		t.Helper()
		installs++
		app := filepath.Join(private, "app", strconv.Itoa(installs))
		if os.MkdirAll(app, 0700) != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600) != nil {
			t.Fatal("app")
		}
		if out, err := run(reader, "npm-prod", app, "install", "release-words"); err != nil {
			return out, err
		}
		cmd := exec.Command(node, "-e", "process.stdout.write(require('release-words'))")
		cmd.Dir = app
		said, err := cmd.CombinedOutput()
		return string(said), err
	}
	call := func(token, method, target, body string) (int, string) {
		w := mavenHTTP(t, p.s, token, method, target, body, "Idempotency-Key", "npm-release-"+strconv.FormatInt(time.Now().UnixNano(), 10))
		return w.Code, w.Body.String()
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"npm-builds": "npm-prod"}}`); code != 200 {
		t.Fatal("stage", code, out)
	}
	promote := func(version string) {
		t.Helper()
		if code, out := call(builder, "POST", "/api/v1/releases", `{"name": "words", "version": "`+version+`", "artifacts": [{"repository": "npm-builds", "path": "release-words/-/release-words-`+version+`.tgz"}]}`); code != 201 {
			t.Fatal("release", version, code, out)
		}
		if code, out := call(qa, "POST", "/api/v1/releases/words/"+version+"/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
			t.Fatal("approve", version, code, out)
		}
		if code, out := call(builder, "POST", "/api/v1/releases/words/"+version+"/promote", `{"stage": "prod"}`); code != 200 {
			t.Fatal("promote", version, code, out)
		}
	}
	if out, err := installed(); err == nil {
		t.Fatal("installed from the stage repository before promotion", out)
	}
	promote("1.0.0")
	if said, err := installed(); err != nil || said != "1.0.0" {
		t.Fatal("npm install after promoting 1.0.0", err, said)
	}
	promote("1.1.0")
	if said, err := installed(); err != nil || said != "1.1.0" {
		t.Fatal("npm install after promoting 1.1.0", err, said)
	}
	if code, out := call(builder, "POST", "/api/v1/releases/words/stages/prod/rollback", `{"version": "1.0.0"}`); code != 200 {
		t.Fatal("rollback", code, out)
	}
	if said, err := installed(); err != nil || said != "1.0.0" {
		t.Fatal("npm install after rolling back to 1.0.0", err, said)
	}
	w := mavenHTTP(t, p.s, reader, "GET", "/npm/npm-prod/release-words", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"dist-tags":{"latest":"1.0.0"}`) {
		t.Fatal("stage packument", w.Code, w.Body.String())
	}
}
