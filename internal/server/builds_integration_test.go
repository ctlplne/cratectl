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
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock curl records build-info documents in the common JSON shape for a
// library, an application that depends on it and a bundle that depends on
// the application. Outputs must already be stored, secret-like properties
// and URL credentials are never kept, build numbers are immutable, and the
// dependency graph answers which builds produced a digest and which are
// impacted transitively, within depth, without revealing builds whose
// outputs the caller cannot read or another tenant's builds.
func TestBuildInfoAndDependencyGraphWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "builds-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "ci", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "hidden", Format: "generic", Mode: "hosted", Access: "restricted"})
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, "ci-bot", "writer", token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ci := token
	reader := provisionReader(t, p, "graph-reader")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: builds-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			file := filepath.Join(private, "b"+strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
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
	put := func(repo, path, body string) string {
		t.Helper()
		mavenPut(t, p.s, p.sourceOwner, repo, path, body)
		return crypt.Digest([]byte(body))
	}
	buildInfo := func(name, number string, outputs map[string]string, deps map[string]string, extra string) string {
		artifacts, dependencies := []string{}, []string{}
		for file, digest := range outputs {
			artifacts = append(artifacts, `{"type": "tar", "name": "`+file+`", "sha1": "ignored", "md5": "ignored", "sha256": "`+digest+`"}`)
		}
		for id, digest := range deps {
			dependencies = append(dependencies, `{"id": "`+id+`", "type": "tar", "sha256": "`+digest+`", "scopes": ["compile"]}`)
		}
		return `{"version": "1.0.1", "name": "` + name + `", "number": "` + number + `", "started": "2026-12-16T09:00:00.000+0000", "durationMillis": 1200,
 "agent": {"name": "GitHub Actions", "version": "2.320"}, "buildAgent": {"name": "Generic", "version": "1"}, "principal": "ci", ` + extra + `
 "modules": [{"id": "` + name + `:` + number + `", "type": "generic", "artifacts": [` + strings.Join(artifacts, ",") + `], "dependencies": [` + strings.Join(dependencies, ",") + `]}]}`
	}
	lib := put("ci", "lib/1.0/lib.tar", "lib 1.0\n")
	app := put("ci", "app/7/app.tar", "app 7\n")
	bundle := put("ci", "bundle/3/bundle.tar", "bundle 3\n")
	secret := put("hidden", "tool/1/tool.tar", "tool 1\n")
	unstored := crypt.Digest([]byte("never published\n"))

	if code, _ := call(reader, "PUT", "/api/v1/builds", buildInfo("lib", "1", map[string]string{"lib.tar": lib}, nil, "")); code != 403 {
		t.Fatal("a reader recorded a build", code)
	}
	if code, out := call(ci, "PUT", "/api/v1/builds", buildInfo("lib", "0", map[string]string{"lib.tar": unstored}, nil, "")); code != 409 {
		t.Fatal("a build with an unstored output was recorded", code, out)
	}
	props := `"vcs": [{"revision": "4f2c1e0", "url": "https://ci-user:hunter2@git.example.test/acme/lib.git", "branch": "main"}],
 "properties": {"buildInfo.env.CI": "true", "buildInfo.env.GITHUB_TOKEN": "ghs_hidden", "buildInfo.env.AWS_SECRET_ACCESS_KEY": "hidden", "buildInfo.env.RUNNER_OS": "Linux"},`
	code, out := call(ci, "PUT", "/api/v1/builds", buildInfo("lib", "1", map[string]string{"lib.tar": lib}, nil, props))
	if code != 201 || !strings.Contains(out, `"dropped_properties":2`) || strings.Contains(out, "hunter2") || strings.Contains(out, "ghs_hidden") || !strings.Contains(out, "4f2c1e0") || !strings.Contains(out, "RUNNER_OS") {
		t.Fatal("record lib build", code, out)
	}
	if code, _ := call(ci, "PUT", "/api/v1/builds", buildInfo("lib", "1", map[string]string{"lib.tar": lib}, nil, "")); code != 409 {
		t.Fatal("a build number was redefined", code)
	}
	for _, b := range []string{
		buildInfo("app", "7", map[string]string{"app.tar": app}, map[string]string{"acme:lib:1.0": lib, "external:zlib:1.3": unstored}, ""),
		buildInfo("bundle", "3", map[string]string{"bundle.tar": bundle}, map[string]string{"acme:app:7": app}, ""),
		buildInfo("tooling", "1", map[string]string{"tool.tar": secret}, map[string]string{"acme:lib:1.0": lib}, ""),
	} {
		if code, out := call(ci, "PUT", "/api/v1/builds", b); code != 201 && !(code == 409 && strings.Contains(b, "tooling")) {
			t.Fatal("record build", code, out)
		}
	}
	// The CI writer cannot read the restricted repository, so the tooling
	// build was refused; an administrator records it.
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/builds", buildInfo("tooling", "1", map[string]string{"tool.tar": secret}, map[string]string{"acme:lib:1.0": lib}, "")); code != 201 {
		t.Fatal("record tooling build", code, out)
	}
	if code, out := call(reader, "GET", "/api/v1/builds?name=app&number=7", ""); code != 200 || !strings.Contains(out, `"identifier":"external:zlib:1.3"`) || !strings.Contains(out, `"path":"lib/1.0/lib.tar"`) {
		t.Fatal("read app build", code, out)
	}
	if code, _ := call(reader, "GET", "/api/v1/builds?name=tooling&number=1", ""); code != 404 {
		t.Fatal("a build with unreadable outputs was revealed", code)
	}
	graph := func(token, digest, depth string) store.Graph {
		t.Helper()
		code, out := call(token, "GET", "/api/v1/graph?digest="+digest+"&depth="+depth, "")
		var g store.Graph
		if code != 200 || json.Unmarshal([]byte(out), &g) != nil {
			t.Fatal("graph", code, out)
		}
		return g
	}
	names := func(nodes []store.GraphNode) string {
		out := []string{}
		for _, n := range nodes {
			out = append(out, n.Name+"#"+n.Number+"@"+strconv.Itoa(n.Depth))
		}
		return strings.Join(out, ",")
	}
	if g := graph(reader, lib, "8"); names(g.ProducedBy) != "lib#1@0" || names(g.Impacted) != "app#7@1,bundle#3@2" || len(g.StoredAt) != 1 || g.StoredAt[0] != "ci/lib/1.0/lib.tar" {
		t.Fatal("reader graph", names(g.ProducedBy), names(g.Impacted), g.StoredAt)
	}
	if g := graph(reader, lib, "1"); names(g.Impacted) != "app#7@1" {
		t.Fatal("depth-limited graph", names(g.Impacted))
	}
	if g := graph(p.sourceOwner, lib, "8"); names(g.Impacted) != "app#7@1,tooling#1@1,bundle#3@2" {
		t.Fatal("administrator graph", names(g.Impacted))
	}
	if g := graph(reader, unstored, "2"); len(g.StoredAt) != 0 || names(g.Impacted) != "app#7@1,bundle#3@2" {
		t.Fatal("graph for an external dependency", g.StoredAt, names(g.Impacted))
	}
	if code, _ := call(reader, "GET", "/api/v1/graph?digest=nothex&depth=2", ""); code < 400 {
		t.Fatal("an invalid digest was accepted", code)
	}
	if code, _ := call(p.replicaAdmin, "GET", "/api/v1/builds?name=app&number=7", ""); code != 404 {
		t.Fatal("another tenant read a build", code)
	}
	if g := graph(p.replicaAdmin, lib, "8"); len(g.ProducedBy)+len(g.Impacted)+len(g.StoredAt) != 0 {
		t.Fatal("another tenant saw the graph", g)
	}
}
