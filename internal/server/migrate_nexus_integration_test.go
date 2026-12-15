//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// nexusImage is Nexus Repository OSS 3.70.4, the last EPL-licensed release,
// which runs without accepting a separate license agreement.
const nexusImage = "sonatype/nexus3@sha256:21e3ecb4f2287e2939be6b6bdbfb8676c764a17b15df44be1ceb31f18de63bb3"

// The cratectl migration tool moves hosted raw and Maven repositories from a
// real Nexus Repository into cratectl. It runs inside the Nexus container (so
// no port is published) and reaches cratectl over TLS. A dry-run plan
// inventories repositories, assets, roles, conflicts and capacity and changes
// nothing; an interrupted sync resumes from its checkpoint; a later sync
// copies only what is new; verification compares the whole inventory; and
// cutover makes the source read-only only when authorized, which rollback
// undoes. Copied bytes download unchanged through cratectl.
func TestNexusMigrationWithRealNexus(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Nexus Repository; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPairWith(t, "migrate-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "raw-docs", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "raw-conflict", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "maven-libs", Format: "maven", Mode: "hosted", Access: "tenant"})
	mavenPut(t, p.s, p.sourceOwner, "raw-conflict", "docs/readme.txt", "different readme\n")
	private := t.TempDir()
	// A Linux build of the candidate CLI runs inside the container.
	binary := filepath.Join(private, "bin", "cratectl")
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", binary, "./cmd/cratectl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux CLI build", err, string(out))
	}
	name := "cratectl-nexus-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	run := func(want bool, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, args...)
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("docker", args, err, out.String())
		}
		return out.String()
	}
	if strings.TrimSpace(run(true, "images", "-q", nexusImage)) == "" {
		run(true, "pull", "--platform", "linux/amd64", nexusImage)
	}
	run(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", name, "--add-host", "example.com:host-gateway",
		"-e", "INSTALL4J_ADD_VM_PARAMS=-Xms1g -Xmx1g -XX:MaxDirectMemorySize=1g -Djava.util.prefs.userRoot=/nexus-data/javaprefs", nexusImage)
	defer exec.Command(docker, "stop", name).Run()
	exec := func(want bool, script string) string {
		t.Helper()
		return run(want, "exec", "-u", "0", name, "sh", "-c", script)
	}
	ready := false
	for attempt := 0; attempt < 120 && !ready; attempt++ {
		out, _ := exec2(docker, "exec", name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8081/service/rest/v1/status/writable")
		if strings.TrimSpace(out) == "200" {
			ready = true
			break
		}
		time.Sleep(5 * time.Second)
	}
	if !ready {
		t.Fatal("Nexus did not become writable", run(false, "logs", "--tail", "40", name))
	}
	nexus := `A="admin:$(cat /nexus-data/admin.password)"; B=http://127.0.0.1:8081; `
	exec(true, nexus+`curl -sf -u "$A" -X POST -H 'Content-Type: application/json' $B/service/rest/v1/repositories/raw/hosted -d '{"name":"raw-src","online":true,"storage":{"blobStoreName":"default","strictContentTypeValidation":false,"writePolicy":"ALLOW"}}'`)
	exec(true, nexus+`curl -sf -u "$A" -X POST -H 'Content-Type: application/json' $B/service/rest/v1/repositories/maven/hosted -d '{"name":"maven-src","online":true,"storage":{"blobStoreName":"default","strictContentTypeValidation":false,"writePolicy":"ALLOW_ONCE"},"maven":{"versionPolicy":"RELEASE","layoutPolicy":"STRICT","contentDisposition":"INLINE"}}'`)
	files := map[string]string{
		"raw-src/docs/readme.txt":                "Acme documentation\n",
		"raw-src/docs/guide/intro.md":            "# Introduction\n",
		"raw-src/bin/tool-1.0.tgz":               strings.Repeat("tool bytes ", 500),
		"maven-src/com/acme/lib/1.0/lib-1.0.jar": "PK fake jar bytes for lib 1.0\n",
		"maven-src/com/acme/lib/1.0/lib-1.0.pom": "<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>lib</artifactId><version>1.0</version></project>\n",
		"maven-src/com/acme/app/2.0/app-2.0.jar": "PK fake jar bytes for app 2.0\n",
	}
	upload := func(path, body string) {
		t.Helper()
		local := filepath.Join(private, "upload")
		os.WriteFile(local, []byte(body), 0644)
		run(true, "cp", local, name+":/tmp/upload")
		exec(true, nexus+`curl -sf -u "$A" --upload-file /tmp/upload $B/repository/`+path)
	}
	for path, body := range files {
		upload(path, body)
	}
	// Migration configuration inside the container, owner-private.
	token := filepath.Join(private, "admin.token")
	os.WriteFile(token, []byte(p.sourceOwner), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1), "token_file": "/opt/migrate/admin.token", "ca_file": "/opt/migrate/ca.pem"})
	os.WriteFile(filepath.Join(private, "client.json"), config, 0600)
	exec(true, "mkdir -m 700 -p /opt/migrate/state && cp /nexus-data/admin.password /opt/migrate/source.password && chmod 600 /opt/migrate/source.password")
	for _, f := range [][2]string{{binary, "/opt/migrate/cratectl"}, {token, "/opt/migrate/admin.token"}, {filepath.Join(private, "client.json"), "/opt/migrate/client.json"}, {p.caFile, "/opt/migrate/ca.pem"}} {
		run(true, "cp", f[0], name+":"+f[1])
	}
	exec(true, "chmod 600 /opt/migrate/admin.token /opt/migrate/client.json && chmod 755 /opt/migrate/cratectl")
	migrate := func(want bool, command string, extra ...string) string {
		t.Helper()
		args := append([]string{"exec", "-u", "0", name, "/opt/migrate/cratectl", "migrate-nexus", command, "--source", "http://127.0.0.1:8081", "--source-user", "admin",
			"--source-password-file", "/opt/migrate/source.password", "--config", "/opt/migrate/client.json", "--state", "/opt/migrate/state"}, extra...)
		return run(want, args...)
	}
	mapping := []string{"--map", "raw-src=raw-docs", "--map", "maven-src=maven-libs", "--map", "nuget-hosted=raw-docs"}
	// Dry run: an inventory and plan that change nothing.
	out := migrate(true, "plan", mapping...)
	var plan struct {
		Mappings []struct {
			Source, Target string
			Supported      bool
			Assets, Copy   int
			Conflicts      int
		} `json:"mappings"`
		CapacityBytes int64    `json:"capacity_bytes"`
		Unsupported   []string `json:"unsupported"`
		Changed       bool     `json:"changed"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || plan.Changed || len(plan.Mappings) != 3 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy != 3 || plan.Mappings[1].Copy < 3 || plan.Mappings[2].Supported || plan.CapacityBytes < int64(len(files["raw-src/bin/tool-1.0.tgz"])) {
		t.Fatal("plan", out)
	}
	if joined := strings.Join(plan.Unsupported, ";"); !strings.Contains(joined, "nuget-hosted") || !strings.Contains(joined, "roles") || !strings.Contains(joined, "maven-central: not mapped") {
		t.Fatal("unsupported inventory", plan.Unsupported)
	}
	saved := exec(true, "cat /opt/migrate/state/plan.json")
	if !strings.Contains(saved, `"cutover_procedure"`) || !strings.Contains(saved, `"source_server": "Nexus/3.70.4`) {
		t.Fatal("saved plan", saved[:min(len(saved), 2000)])
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/raw-docs/docs/readme.txt", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	conflict := migrate(true, "plan", "--map", "raw-src=raw-conflict")
	if !strings.Contains(conflict, `"conflicts":1`) {
		t.Fatal("conflict plan", conflict)
	}
	// An interrupted sync resumes from its checkpoint.
	migrate(false, "sync", append(mapping[:4:4], "--max-assets", "2")...)
	if checkpoint := exec(true, "cat /opt/migrate/state/checkpoint.json"); strings.Count(checkpoint, `"raw-src`)+strings.Count(checkpoint, `"maven-src`) != 2 {
		t.Fatal("checkpoint after interruption", checkpoint)
	}
	out = migrate(true, "sync", mapping[:4]...)
	if !strings.Contains(out, `"resumed_from_checkpoint":2`) || strings.Contains(out, `"copied":0,`) {
		t.Fatal("resumed sync", out)
	}
	out = migrate(true, "verify", mapping[:4]...)
	if !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"missing":[]`) {
		t.Fatal("verify", out)
	}
	// Copied bytes download unchanged through cratectl.
	for path, body := range files {
		repo, rest, _ := strings.Cut(path, "/")
		target := map[string]string{"raw-src": "raw-docs", "maven-src": "maven-libs"}[repo]
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/"+target+"/"+rest, ""); w.Code != 200 || w.Body.String() != body {
			t.Fatal("migrated bytes", path, w.Code)
		}
	}
	// Incremental: only the new asset is copied.
	upload("raw-src/docs/changelog.txt", "1.1: new\n")
	out = migrate(true, "sync", mapping[:4]...)
	if !strings.Contains(out, `"copied":1,`) {
		t.Fatal("incremental sync", out)
	}
	if out = migrate(true, "verify", mapping[:4]...); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify after incremental", out)
	}
	// Cutover needs explicit authority and makes the source read-only.
	if out = migrate(false, "cutover", mapping[:4]...); !strings.Contains(out, "authorize-source-change") {
		t.Fatal("unauthorized cutover", out)
	}
	upload("raw-src/docs/before-cutover.txt", "still writable\n")
	migrate(true, "sync", mapping[:4]...)
	out = migrate(true, "cutover", append(mapping[:4:4], "--authorize-source-change")...)
	var cutover struct {
		Cutover map[string]string `json:"cutover"`
	}
	if json.Unmarshal([]byte(out), &cutover) != nil || cutover.Cutover["raw-src"] != "ALLOW -> DENY" || cutover.Cutover["maven-src"] != "ALLOW_ONCE -> DENY" {
		t.Fatal("cutover", out)
	}
	os.WriteFile(filepath.Join(private, "upload"), []byte("after\n"), 0644)
	run(true, "cp", filepath.Join(private, "upload"), name+":/tmp/upload")
	if code := exec(true, nexus+`curl -s -o /dev/null -w '%{http_code}' -u "$A" --upload-file /tmp/upload $B/repository/raw-src/docs/after.txt`); code != "400" {
		t.Fatal("the source accepted a write after cutover", code)
	}
	// Rollback restores the recorded write policies.
	out = migrate(true, "rollback", append(mapping[:4:4], "--authorize-source-change")...)
	if !strings.Contains(out, "DENY") {
		t.Fatal("rollback", out)
	}
	if code := exec(true, nexus+`curl -s -o /dev/null -w '%{http_code}' -u "$A" --upload-file /tmp/upload $B/repository/raw-src/docs/after.txt`); code != "201" {
		t.Fatal("the source stayed read-only after rollback", code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/raw-docs/docs/before-cutover.txt", ""); w.Code != 200 {
		t.Fatal("final sync before cutover", w.Code)
	}
}

// exec2 runs a command and returns its output without failing the test.
func exec2(program string, args ...string) (string, error) {
	out, err := exec.Command(program, args...).CombinedOutput()
	return string(out), err
}
