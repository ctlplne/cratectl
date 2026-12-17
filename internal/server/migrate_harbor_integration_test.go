//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"go.yaml.in/yaml/v3"
)

const (
	harborPrepareImage = "docker.io/goharbor/prepare@sha256:c21cd339f1dd5ac60c6d91f397675660f634726c0bf8cab5d3a1d4f1da124b28"
	harborCurlImage    = "docker.io/curlimages/curl@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
	harborOrasImage    = "ghcr.io/oras-project/oras@sha256:5fabb4e523de1781443c227fca62782a51aeacd044413c07f54dc64935d7f013"
	// busybox 1.37.0's multi-platform (Linux-only) index.
	harborFixtureIndex = "docker.io/library/busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"
)

// Stock Harbor 2.16.0 (its own containers, on a private Docker network with
// no published ports) holds a file artifact pushed by stock oras and a
// multi-platform image copied in by oras. The candidate cratectl
// migrate-harbor, run in a container on that network, plans, copies (every
// manifest and blob digest-checked, the index's children included) and
// verifies the project into a cratectl OCI repository, where stock oras
// fetches the same digests; a second sync copies nothing; cutover makes
// Harbor read-only so a push fails, and rollback restores it.
func TestMigrateHarborWithStockHarbor(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Harbor; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	installer := filepath.Join(root, ".cache/cratectl-harbor-2.16.0/harbor")
	if _, err := os.Stat(filepath.Join(installer, "harbor.yml.tmpl")); err != nil {
		t.Fatal("the Harbor 2.16.0 online installer is required at", installer, err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("stock oras is required at", oras, err)
	}
	run := func(want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("docker", args[:min(len(args), 6)], err, out.String())
		}
		return out.String()
	}
	suffix, _ := crypt.Token()
	project := "cratectl-harbor-" + strings.ToLower(regexp.MustCompile(`[^a-zA-Z0-9]`).ReplaceAllString(suffix, ""))[:10]
	network := project + "_harbor"
	work := t.TempDir()
	password := "Cr" + suffix[:20] + "9"
	data := filepath.Join(work, "data")
	for _, dir := range []string{data, filepath.Join(work, "input"), filepath.Join(work, "common", "config")} {
		os.MkdirAll(dir, 0700)
	}
	tmpl, _ := os.ReadFile(filepath.Join(installer, "harbor.yml.tmpl"))
	config := regexp.MustCompile(`(?m)^https:\n(  .*\n)+`).ReplaceAllString(string(tmpl), "")
	config = strings.NewReplacer("hostname: reg.mydomain.com", "hostname: proxy", "harbor_admin_password: Harbor12345", "harbor_admin_password: "+password, "data_volume: /data", "data_volume: "+data).Replace(config)
	os.WriteFile(filepath.Join(work, "input", "harbor.yml"), []byte(config), 0600)
	// On Linux Harbor's containers own what they write into the mounted
	// directories; hand it back before the temporary directory is removed,
	// whether or not Harbor started.
	composeFile := filepath.Join(work, "docker-compose.cratectl.yml")
	t.Cleanup(func() {
		if _, err := os.Stat(composeFile); err == nil {
			exec.Command(docker, "compose", "-p", project, "-f", composeFile, "down", "-v", "--remove-orphans").Run()
		}
		exec.Command(docker, "run", "--rm", "-u", "0", "--entrypoint", "chown", "-v", work+":/work", harborCurlImage, "-R", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "/work").Run()
	})
	run(true, "run", "--rm", "--name", project+"-prepare", "-v", filepath.Join(work, "input")+":/input", "-v", data+":/data", "-v", work+":/compose_location", "-v", filepath.Join(work, "common", "config")+":/config", harborPrepareImage, "prepare")
	raw, err := os.ReadFile(filepath.Join(work, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var compose map[string]any
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatal(err)
	}
	services := compose["services"].(map[string]any)
	delete(services, "log")
	for name, v := range services {
		svc := v.(map[string]any)
		delete(svc, "logging")
		delete(svc, "ports")
		svc["container_name"] = project + "-" + name
		if deps, ok := svc["depends_on"].([]any); ok {
			kept := []any{}
			for _, d := range deps {
				if d != "log" {
					kept = append(kept, d)
				}
			}
			svc["depends_on"] = kept
		}
	}
	rewritten, _ := yaml.Marshal(compose)
	os.WriteFile(composeFile, rewritten, 0600)
	// Compose reads the env files prepare wrote as root on Linux; let this
	// user read them without changing the owners Harbor's containers need.
	run(true, "run", "--rm", "-u", "0", "--entrypoint", "chmod", "-v", work+":/work", harborCurlImage, "-R", "a+rX", "/work/common")
	run(true, "compose", "-p", project, "-f", composeFile, "up", "-d")
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(3 * time.Second) {
		status := strings.TrimSpace(run(true, "inspect", "-f", "{{.State.Health.Status}}", project+"-core"))
		if status == "healthy" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Harbor did not become healthy", run(true, "logs", "--tail", "40", project+"-core"))
		}
	}
	curl := func(args ...string) string {
		return run(true, append([]string{"run", "--rm", "--network", network, harborCurlImage, "-s", "-u", "admin:" + password}, args...)...)
	}
	for deadline := time.Now().Add(2 * time.Minute); !strings.Contains(curl("http://proxy:8080/api/v2.0/systeminfo"), "harbor_version"); time.Sleep(3 * time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("Harbor's API did not answer")
		}
	}
	if code := curl("-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "Content-Type: application/json", "-d", `{"project_name":"apps","metadata":{"public":"false"}}`, "http://proxy:8080/api/v2.0/projects"); code != "201" {
		t.Fatal("create project", code)
	}
	// Two members whose roles the migration translates: a developer and a
	// guest, each with a generated password.
	for _, member := range []struct {
		name string
		role int
	}{{"alice-dev", 2}, {"bob-guest", 3}} {
		secret, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		user := `{"username":"` + member.name + `","email":"` + member.name + `@example.invalid","realname":"` + member.name + `","password":"Aa1` + secret[:20] + `","comment":"cratectl fixture"}`
		if code := curl("-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "Content-Type: application/json", "-d", user, "http://proxy:8080/api/v2.0/users"); code != "201" {
			t.Fatal("create Harbor user", member.name, code)
		}
		body := `{"role_id":` + strconv.Itoa(member.role) + `,"member_user":{"username":"` + member.name + `"}}`
		if code := curl("-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H", "Content-Type: application/json", "-d", body, "http://proxy:8080/api/v2.0/projects/apps/members"); code != "201" {
			t.Fatal("add project member", member.name, code)
		}
	}
	fixtures := filepath.Join(work, "fixtures")
	os.MkdirAll(fixtures, 0700)
	os.WriteFile(filepath.Join(fixtures, "notes.txt"), []byte("release notes held in Harbor\n"), 0644)
	orasRun := func(want bool, args ...string) string {
		return run(want, append([]string{"run", "--rm", "--network", network, "-v", fixtures + ":/work", "-w", "/work", harborOrasImage}, args...)...)
	}
	orasRun(true, "push", "--plain-http", "-u", "admin", "-p", password, "proxy:8080/apps/notes:1.0", "notes.txt:text/plain")
	for attempt := 0; ; attempt++ {
		var out bytes.Buffer
		cmd := exec.Command(docker, "run", "--rm", "--network", network, harborOrasImage, "cp", "--to-plain-http", "--to-username", "admin", "--to-password", password, "-r", harborFixtureIndex, "proxy:8080/apps/busybox:1.37.0")
		cmd.Stdout, cmd.Stderr = &out, &out
		if cmd.Run() == nil {
			break
		}
		if attempt == 2 {
			t.Fatal("copy the fixture image into Harbor", out.String())
		}
		time.Sleep(10 * time.Second)
	}

	// The target and the migration client.
	p, done := newReplicationPairWith(t, "harbor-other", true)
	defer done()
	// Image layers exceed the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	// Restricted, so the translated member grants decide who reads it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "harbor-apps", Format: "oci", Mode: "hosted", Access: "restricted"})
	arch := runtime.GOARCH
	clientDir := filepath.Join(work, "client")
	os.MkdirAll(clientDir, 0755)
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", filepath.Join(clientDir, "cratectl"), "./cmd/cratectl")
	build.Dir, build.Env = root, append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOMODCACHE="+filepath.Join(root, ".cache/go-mod"), "GOCACHE="+filepath.Join(root, ".cache/go-build"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("build the linux client", err, string(out))
	}
	ca, _ := os.ReadFile(p.caFile)
	// The client refuses private files that others can read; write them
	// private whatever the umask.
	os.WriteFile(filepath.Join(clientDir, "ca.pem"), ca, 0600)
	os.WriteFile(filepath.Join(clientDir, "token"), []byte(p.sourceOwner), 0600)
	os.WriteFile(filepath.Join(clientDir, "harbor.pw"), []byte(password+"\n"), 0600)
	target := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	// The client reaches cratectl as example.com, so that is its public URL
	// (upload Locations are absolute).
	p.s.PublicURL = target
	clientConfig, _ := json.Marshal(map[string]any{"version": 1, "url": target, "token_file": "/client/token", "ca_file": "/client/ca.pem"})
	os.WriteFile(filepath.Join(clientDir, "client.json"), clientConfig, 0600)
	migrate := func(want bool, args ...string) string {
		t.Helper()
		// The client runs as the owner of its private files, as an operator would.
		full := append([]string{"run", "--rm", "--network", network, "--add-host", "example.com:host-gateway", "-u", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
			"-v", clientDir + ":/client", "--entrypoint", "/client/cratectl", harborCurlImage, "migrate-harbor"}, args...)
		full = append(full, "--source", "http://proxy:8080", "--password-file", "/client/harbor.pw", "--config", "/client/client.json", "--state", "/client/state", "--map", "apps=harbor-apps",
			"--grant", "alice-dev=harbor-dev", "--grant", "bob-guest=harbor-guest")
		return run(want, full...)
	}
	// The password file must be private inside the container too.
	os.Chmod(filepath.Join(clientDir, "harbor.pw"), 0600)
	plan := migrate(true, "plan")
	var planned struct {
		Grants []struct {
			Actor, Target string
			Read, Write   bool
		} `json:"grants"`
		Untranslated []string `json:"untranslated_members"`
	}
	if !strings.Contains(plan, `"artifacts":2`) || !strings.Contains(plan, `"copy":2`) || json.Unmarshal([]byte(plan), &planned) != nil || len(planned.Grants) != 2 ||
		planned.Grants[0].Actor != "harbor-dev" || !planned.Grants[0].Write || planned.Grants[1].Actor != "harbor-guest" || planned.Grants[1].Write ||
		!strings.Contains(strings.Join(planned.Untranslated, ";"), "user admin (projectAdmin) is not named") {
		t.Fatal("plan", plan)
	}
	if out := migrate(true, "sync"); !strings.Contains(out, `"copied":2`) {
		t.Fatal("sync", out)
	}
	if out := migrate(true, "verify"); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	if out := migrate(true, "sync"); !strings.Contains(out, `"copied":0`) {
		t.Fatal("a repeated sync copied again", out)
	}
	// Stock oras reads the migrated artifacts from cratectl.
	orasAs := func(token string, want bool, args ...string) string {
		var out bytes.Buffer
		cmd := exec.Command(oras, append(args, "--ca-file", p.caFile, "--username", "token", "--password", token)...)
		cmd.Env, cmd.Stdout, cmd.Stderr, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}, &out, &out, fixtures
		if err := cmd.Run(); (err == nil) != want {
			t.Fatal("oras", args, err, out.String())
		}
		return out.String()
	}
	orasHost := func(args ...string) string { return orasAs(p.sourceOwner, true, args...) }
	p.s.PublicURL = p.base
	host := strings.TrimPrefix(p.base, "https://")
	if out := orasHost("manifest", "fetch", "--descriptor", host+"/harbor-apps/busybox:1.37.0"); !strings.Contains(out, "sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028") {
		t.Fatal("the migrated index differs", out)
	}
	pulled := t.TempDir()
	orasHost("pull", "--output", pulled, host+"/harbor-apps/notes:1.0")
	if got, _ := os.ReadFile(filepath.Join(pulled, "notes.txt")); string(got) != "release notes held in Harbor\n" {
		t.Fatal("the migrated file artifact differs", string(got))
	}
	// The translated grants admit the named members only: the guest reads
	// and cannot push, the developer pushes, and an actor no member names is
	// refused.
	provision := func(actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	guest, developer, stranger := provision("harbor-guest", "reader"), provision("harbor-dev", "writer"), provision("harbor-stranger", "reader")
	orasAs(guest, true, "manifest", "fetch", "--descriptor", host+"/harbor-apps/notes:1.0")
	orasAs(stranger, false, "manifest", "fetch", "--descriptor", host+"/harbor-apps/notes:1.0")
	orasAs(guest, false, "push", host+"/harbor-apps/notes:guest", "notes.txt:text/plain")
	orasAs(developer, true, "push", host+"/harbor-apps/notes:developer", "notes.txt:text/plain")

	// Cutover makes Harbor read-only; rollback restores it.
	migrate(false, "cutover")
	migrate(true, "cutover", "--authorize-source-change")
	orasRun(false, "push", "--plain-http", "-u", "admin", "-p", password, "proxy:8080/apps/notes:2.0", "notes.txt:text/plain")
	migrate(true, "rollback", "--authorize-source-change")
	orasRun(true, "push", "--plain-http", "-u", "admin", "-p", password, "proxy:8080/apps/notes:2.0", "notes.txt:text/plain")
}
