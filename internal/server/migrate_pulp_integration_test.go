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

// pulpImage is Pulp 3's all-in-one image (multi-architecture index).
const pulpImage = "docker.io/pulp/pulp@sha256:451c344b8c469570c151c36259c67f6e26c93cfae4855df74b4431842a7e97c3"

// cratectl migrate-pulp plans, syncs (resuming an interrupted run),
// verifies and incrementally re-syncs a Pulp file repository from a real
// Pulp 3 server, downloading through the repository's distribution; Pulp
// cannot freeze repositories through its API, so cutover refuses until the
// operator attests a manual freeze, records the source inventory
// fingerprint, and rollback reports a later source change.
func TestPulpMigrationWithRealPulp(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Pulp; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-files", Format: "generic", Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	binary := filepath.Join(private, "bin", "cratectl")
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", binary, "./cmd/cratectl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux CLI build", err, string(out))
	}
	settings := filepath.Join(private, "pulp-settings")
	os.MkdirAll(settings, 0755)
	os.WriteFile(filepath.Join(settings, "settings.py"), []byte("CONTENT_ORIGIN='http://127.0.0.1'\nSECRET_KEY='cratectl-local-test-secret-key-0123456789abcdef'\nANALYTICS=False\n"), 0644)
	name := "cratectl-pulp-" + strconv.FormatInt(time.Now().UnixNano(), 36)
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
	run(true, "run", "--detach", "--rm", "--name", name, "--add-host", "example.com:host-gateway", "-v", settings+":/etc/pulp", pulpImage)
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "2", name).Run() })
	// On Linux the container's root owns what it writes into the mounted
	// settings; hand it back before the test's temporary directory is removed.
	t.Cleanup(func() {
		exec.Command(docker, "exec", "-u", "0", name, "chown", "-R", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "/etc/pulp").Run()
	})
	inside := func(want bool, script string) string {
		t.Helper()
		return run(want, "exec", "-u", "0", name, "sh", "-c", script)
	}
	ready := false
	for attempt := 0; attempt < 60 && !ready; attempt++ {
		out, _ := exec2(docker, "exec", name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1/pulp/api/v3/status/")
		ready = strings.TrimSpace(out) == "200"
		if !ready {
			time.Sleep(5 * time.Second)
		}
	}
	if !ready {
		t.Fatal("Pulp did not become ready", run(false, "logs", "--tail", "40", name))
	}
	inside(true, "pulpcore-manager reset-admin-password --password cratectl-pulp-pass >/dev/null 2>&1")
	api := `A="-s -u admin:cratectl-pulp-pass"; B=http://127.0.0.1/pulp/api/v3; `
	repoHref := strings.TrimSpace(inside(true, api+`curl $A -X POST -H "Content-Type: application/json" $B/repositories/file/file/ -d '{"name":"files-src","autopublish":true}' >/dev/null;
curl $A "$B/repositories/file/file/?name=files-src" | python3 -c 'import json,sys;print(json.load(sys.stdin)["results"][0]["pulp_href"])'`))
	inside(true, api+`curl $A -X POST -H "Content-Type: application/json" $B/distributions/file/file/ -d '{"name":"files-src","base_path":"files-src","repository":"`+repoHref+`"}' >/dev/null`)
	upload := func(path, body string) {
		t.Helper()
		local := filepath.Join(private, "upload")
		os.WriteFile(local, []byte(body), 0644)
		run(true, "cp", local, name+":/tmp/upload")
		inside(true, api+`T=$(curl $A -X POST -F file=@/tmp/upload -F relative_path=`+path+` -F repository=`+repoHref+` $B/content/file/files/ | python3 -c 'import json,sys;print(json.load(sys.stdin)["task"])');
for i in $(seq 1 60); do S=$(curl $A http://127.0.0.1$T | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])'); [ "$S" = completed ] && exit 0; [ "$S" = failed ] && exit 1; sleep 1; done; exit 1`)
	}
	files := map[string]string{"docs/readme.txt": "Acme documentation\n", "docs/guide/intro.md": "# Introduction\n", "bin/tool-1.0.tgz": strings.Repeat("tool bytes ", 500)}
	for path, body := range files {
		upload(path, body)
	}
	token := filepath.Join(private, "admin.token")
	os.WriteFile(token, []byte(p.sourceOwner), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1), "token_file": "/opt/migrate/admin.token", "ca_file": "/opt/migrate/ca.pem"})
	os.WriteFile(filepath.Join(private, "client.json"), config, 0600)
	os.WriteFile(filepath.Join(private, "source.password"), []byte("cratectl-pulp-pass"), 0600)
	inside(true, "mkdir -m 700 -p /opt/migrate/state")
	for _, f := range [][2]string{{binary, "/opt/migrate/cratectl"}, {token, "/opt/migrate/admin.token"}, {filepath.Join(private, "client.json"), "/opt/migrate/client.json"},
		{p.caFile, "/opt/migrate/ca.pem"}, {filepath.Join(private, "source.password"), "/opt/migrate/source.password"}} {
		run(true, "cp", f[0], name+":"+f[1])
	}
	inside(true, "chmod 600 /opt/migrate/admin.token /opt/migrate/client.json /opt/migrate/source.password && chmod 755 /opt/migrate/cratectl")
	migrate := func(want bool, command string, extra ...string) string {
		t.Helper()
		args := append([]string{"exec", "-u", "0", name, "/opt/migrate/cratectl", "migrate-pulp", command, "--source", "http://127.0.0.1", "--source-user", "admin",
			"--source-password-file", "/opt/migrate/source.password", "--config", "/opt/migrate/client.json", "--state", "/opt/migrate/state", "--map", "files-src=pulp-files"}, extra...)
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
	if saved := inside(true, "cat /opt/migrate/state/plan.json"); !strings.Contains(saved, `"source_server": "Pulp/`) || !strings.Contains(saved, "cratectl-pulp-migration-plan-v1") {
		t.Fatal("saved plan", saved[:min(len(saved), 1500)])
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-files/docs/readme.txt", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	migrate(false, "sync", "--max-assets", "2")
	if out = migrate(true, "sync"); !strings.Contains(out, `"resumed_from_checkpoint":2`) {
		t.Fatal("resumed sync", out)
	}
	if out = migrate(true, "verify"); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	for path, body := range files {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-files/"+path, ""); w.Code != 200 || w.Body.String() != body {
			t.Fatal("migrated bytes", path, w.Code)
		}
	}
	upload("docs/changelog.txt", "1.1: new\n")
	if out = migrate(true, "sync"); !strings.Contains(out, `"copied":1,`) {
		t.Fatal("incremental sync", out)
	}
	if out = migrate(false, "cutover", "--authorize-source-change"); !strings.Contains(out, "--source-frozen") {
		t.Fatal("cutover without a manual freeze", out)
	}
	out = migrate(true, "cutover", "--authorize-source-change", "--source-frozen")
	if !strings.Contains(out, `"frozen by operator"`) || !strings.Contains(out, `"source_inventory_sha256"`) {
		t.Fatal("cutover", out)
	}
	upload("docs/late.txt", "written after cutover\n")
	if out = migrate(true, "rollback", "--authorize-source-change", "--source-frozen"); !strings.Contains(out, `"source_changed_since_cutover":true`) {
		t.Fatal("rollback did not report the later source change", out)
	}
}
