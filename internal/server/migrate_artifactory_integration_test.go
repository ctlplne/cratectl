//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// artifactoryImage is Artifactory OSS (multi-architecture index); it
// requires PostgreSQL, run beside it on a project-owned network.
const (
	artifactoryImage   = "releases-docker.jfrog.io/jfrog/artifactory-oss@sha256:d103c0464d33645acdcbfbb6fc61310d7faf14c9893975cbee562487eaeac1d1"
	artifactoryDBImage = "docker.io/library/postgres@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6"
)

// cratectl migrate-artifactory plans, syncs (resuming an interrupted run),
// verifies and incrementally re-syncs a hosted generic repository from a
// real Artifactory OSS server, then cuts over: the OSS edition cannot black
// out a repository through its API, so cutover refuses until the operator
// attests a manual freeze, records the source inventory fingerprint, and
// rollback reports a later source change. Copied bytes download unchanged
// through cratectl.
func TestArtifactoryMigrationWithRealArtifactory(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Artifactory; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPairWith(t, "artifactory-migrate-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "art-docs", Format: "generic", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	binary := filepath.Join(private, "bin", "cratectl")
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", binary, "./cmd/cratectl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux CLI build", err, string(out))
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	network, db, name := "cratectl-artifactory-net-"+suffix, "cratectl-artifactory-db-"+suffix, "cratectl-artifactory-"+suffix
	run := func(want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); (err == nil) != want {
			t.Fatal("docker", args[:min(len(args), 4)], err, out.String())
		}
		return out.String()
	}
	run(true, "network", "create", network)
	t.Cleanup(func() {
		exec.Command(docker, "stop", "--time", "2", name).Run()
		exec.Command(docker, "stop", "--time", "2", db).Run()
		exec.Command(docker, "network", "rm", network).Run()
	})
	run(true, "run", "--detach", "--rm", "--name", db, "--network", network, "-e", "POSTGRES_USER=artifactory", "-e", "POSTGRES_PASSWORD=artifactory-local-pass", "-e", "POSTGRES_DB=artifactory", artifactoryDBImage)
	time.Sleep(8 * time.Second)
	run(true, "run", "--detach", "--rm", "--name", name, "--network", network, "--add-host", "example.com:host-gateway",
		"-e", "JF_SHARED_DATABASE_TYPE=postgresql", "-e", "JF_SHARED_DATABASE_DRIVER=org.postgresql.Driver",
		"-e", "JF_SHARED_DATABASE_URL=jdbc:postgresql://"+db+":5432/artifactory", "-e", "JF_SHARED_DATABASE_USERNAME=artifactory",
		"-e", "JF_SHARED_DATABASE_PASSWORD=artifactory-local-pass", artifactoryImage)
	inside := func(want bool, script string) string {
		t.Helper()
		return run(want, "exec", "-u", "0", name, "sh", "-c", script)
	}
	ready := false
	for attempt := 0; attempt < 60 && !ready; attempt++ {
		out, _ := exec2(docker, "exec", name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8082/artifactory/api/system/ping")
		ready = strings.TrimSpace(out) == "200"
		if !ready {
			time.Sleep(5 * time.Second)
		}
	}
	if !ready {
		t.Fatal("Artifactory did not become ready", run(false, "logs", "--tail", "40", name))
	}
	source := `A="admin:password"; B=http://127.0.0.1:8082/artifactory; `
	files := map[string]string{"docs/readme.txt": "Acme documentation\n", "docs/guide/intro.md": "# Introduction\n", "bin/tool-1.0.tgz": strings.Repeat("tool bytes ", 500)}
	upload := func(p, body string) {
		t.Helper()
		local := filepath.Join(private, "upload")
		os.WriteFile(local, []byte(body), 0644)
		run(true, "cp", local, name+":/tmp/upload")
		inside(true, source+`curl -sf -u "$A" --upload-file /tmp/upload $B/example-repo-local/`+p+` >/dev/null`)
	}
	for p, body := range files {
		upload(p, body)
	}
	token := filepath.Join(private, "admin.token")
	os.WriteFile(token, []byte(p.sourceOwner), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1), "token_file": "/opt/migrate/admin.token", "ca_file": "/opt/migrate/ca.pem"})
	os.WriteFile(filepath.Join(private, "client.json"), config, 0600)
	os.WriteFile(filepath.Join(private, "source.password"), []byte("password"), 0600)
	inside(true, "mkdir -m 700 -p /opt/migrate/state")
	for _, f := range [][2]string{{binary, "/opt/migrate/cratectl"}, {token, "/opt/migrate/admin.token"}, {filepath.Join(private, "client.json"), "/opt/migrate/client.json"},
		{p.caFile, "/opt/migrate/ca.pem"}, {filepath.Join(private, "source.password"), "/opt/migrate/source.password"}} {
		run(true, "cp", f[0], name+":"+f[1])
	}
	inside(true, "chmod 600 /opt/migrate/admin.token /opt/migrate/client.json /opt/migrate/source.password && chmod 755 /opt/migrate/cratectl")
	migrate := func(want bool, command string, extra ...string) string {
		t.Helper()
		args := append([]string{"exec", "-u", "0", name, "/opt/migrate/cratectl", "migrate-artifactory", command, "--source", "http://127.0.0.1:8082", "--source-user", "admin",
			"--source-password-file", "/opt/migrate/source.password", "--config", "/opt/migrate/client.json", "--state", "/opt/migrate/state", "--map", "example-repo-local=art-docs"}, extra...)
		return run(want, args...)
	}
	out := migrate(true, "plan")
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
		Changed bool `json:"changed"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || plan.Changed || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy != 3 {
		t.Fatal("plan", out)
	}
	if saved := inside(true, "cat /opt/migrate/state/plan.json"); !strings.Contains(saved, `"source_server": "Artifactory/`) || !strings.Contains(saved, "cratectl-artifactory-migration-plan-v1") {
		t.Fatal("saved plan", saved[:min(len(saved), 1500)])
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/art-docs/docs/readme.txt", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	migrate(false, "sync", "--max-assets", "2")
	out = migrate(true, "sync")
	if !strings.Contains(out, `"resumed_from_checkpoint":2`) {
		t.Fatal("resumed sync", out)
	}
	if out = migrate(true, "verify"); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	for p2, body := range files {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/art-docs/"+p2, ""); w.Code != 200 || w.Body.String() != body {
			t.Fatal("migrated bytes", p2, w.Code)
		}
	}
	upload("docs/changelog.txt", "1.1: new\n")
	if out = migrate(true, "sync"); !strings.Contains(out, `"copied":1,`) {
		t.Fatal("incremental sync", out)
	}
	if out = migrate(false, "cutover", "--authorize-source-change"); !strings.Contains(out, "--source-frozen") {
		t.Fatal("cutover on an edition without blackout", out)
	}
	out = migrate(true, "cutover", "--authorize-source-change", "--source-frozen")
	var cutover struct {
		Cutover     map[string]string `json:"cutover"`
		Fingerprint string            `json:"source_inventory_sha256"`
	}
	if json.Unmarshal([]byte(out), &cutover) != nil || cutover.Cutover["example-repo-local"] != "frozen by operator" || len(cutover.Fingerprint) != 64 {
		t.Fatal("cutover", out)
	}
	upload("docs/late.txt", "written after cutover\n")
	if out = migrate(true, "rollback", "--authorize-source-change", "--source-frozen"); !strings.Contains(out, `"source_changed_since_cutover":true`) {
		t.Fatal("rollback did not report the later source change", out)
	}
}
