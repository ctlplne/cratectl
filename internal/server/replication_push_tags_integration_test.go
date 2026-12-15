//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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

// Stock npm publishes packages and dist-tags to a source that pushes to a
// push replica in another tenant; stock npm installs from the replica and
// reads its dist-tags. A tag removed at the source is removed by the next
// push, and the replica refuses tag pages before a complete entry pass.
func TestReplicationPushesNPMDistTagsWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "npm-push-replica")
	defer done()
	const repo = "npmpushed"
	p.pushRepositories(repo, "npm")
	registry := p.base + "/npm/" + repo + "/"
	private := t.TempDir()
	runs := 0
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		rc := filepath.Join(home, ".npmrc")
		if err := os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_authToken="+token+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(npm, append(args, "--userconfig", rc, "--cache", filepath.Join(home, "cache"))...)
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	pkg := func(name, dependency, body string) string {
		dir := filepath.Join(private, "src", name)
		manifest := map[string]any{"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl push replication fixture"}
		if dependency != "" {
			manifest["dependencies"] = map[string]string{dependency: "^1.0.0"}
		}
		raw, _ := json.Marshal(manifest)
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "package.json"), raw, 0600) != nil || os.WriteFile(filepath.Join(dir, "index.js"), []byte(body), 0600) != nil {
			t.Fatal("package source", name, err)
		}
		return dir
	}
	words := pkg("pushed-words", "", "module.exports = 'Hello from a push replica';\n")
	for _, dir := range []string{words, pkg("pushed-greeter", "pushed-words", "module.exports = () => require('pushed-words');\n")} {
		if out, err := run(p.sourceOwner, dir, "publish"); err != nil {
			t.Fatal("npm publish", dir, err, out)
		}
	}
	if out, err := run(p.sourceOwner, private, "dist-tag", "add", "pushed-words@1.0.0", "stable"); err != nil {
		t.Fatal("npm dist-tag add", err, out)
	}

	// Tags are refused before the replica holds a complete entry pass.
	w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+repo+"/replication/ingest", `{"begin":true}`)
	var begun struct {
		Token string `json:"token"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &begun) != nil {
		t.Fatal("begin", w.Code, w.Body.String())
	}
	early := `{"token":"` + begun.Token + `","tag_page":true,"tags":[{"package":"pushed-words","tag":"stable","version":"1.0.0"}]}`
	if w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+repo+"/replication/ingest", early); w.Code != 409 || !strings.Contains(w.Body.String(), "replication_entries_incomplete") {
		t.Fatal("tags accepted before entries", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+repo+"/replication/ingest", `{"token":"`+begun.Token+`","end":true}`); w.Code != 200 {
		t.Fatal("end", w.Code, w.Body.String())
	}

	if got := p.push(repo); got["copied"] != 2 || got["tags"] != 3 {
		t.Fatal("first push", got)
	}
	tags := func() map[string]string {
		t.Helper()
		out, err := run(p.replicaReader, private, "view", "pushed-words", "dist-tags", "--json")
		var current map[string]string
		if err != nil || json.Unmarshal([]byte(out), &current) != nil {
			t.Fatal("npm view dist-tags on the replica", err, out)
		}
		return current
	}
	if got := tags(); got["latest"] != "1.0.0" || got["stable"] != "1.0.0" {
		t.Fatal("replica dist-tags", got)
	}
	app := filepath.Join(private, "app")
	if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600) != nil {
		t.Fatal("app", err)
	}
	if out, err := run(p.replicaReader, app, "install", "pushed-greeter"); err != nil {
		t.Fatal("npm install from the push replica", err, out)
	}
	cmd := exec.Command(node, "-e", "process.stdout.write(require('pushed-greeter')())")
	cmd.Dir = app
	if said, err := cmd.CombinedOutput(); err != nil || string(said) != "Hello from a push replica" {
		t.Fatal("installed package from the push replica", err, string(said))
	}

	// A page's prune is bounded by its range: an empty page ending at the
	// greeter's tag removes that tag only, and the next push restores it.
	ctx := context.Background()
	lease, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	pass, err := p.s.DB.AcquireReplicationPass(ctx, p.replica, repo, lease, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := p.s.DB.PruneReplicationTagRange(ctx, p.replica, pass, store.ReplicationTag{}, &store.ReplicationTag{Package: "pushed-greeter", Tag: "latest"}, map[string]bool{})
	if err != nil || removed != 1 {
		t.Fatal("bounded prune", removed, err)
	}
	if err := p.s.DB.ReleaseReplicationPass(ctx, p.replica, pass, ""); err != nil {
		t.Fatal(err)
	}
	if got := tags(); got["latest"] != "1.0.0" || got["stable"] != "1.0.0" {
		t.Fatal("a bounded prune removed tags outside its range", got)
	}
	if got := p.push(repo); got["tags"] != 1 || got["tags_removed"] != 0 {
		t.Fatal("restoring push", got)
	}

	// A tag removed at the source is removed by the next push.
	if out, err := run(p.sourceOwner, private, "dist-tag", "rm", "pushed-words", "stable"); err != nil {
		t.Fatal("npm dist-tag rm", err, out)
	}
	if got := p.push(repo); got["tags_removed"] != 1 || got["copied"] != 0 {
		t.Fatal("tag removal push", got)
	}
	if got := tags(); got["stable"] != "" || got["latest"] != "1.0.0" {
		t.Fatal("replica dist-tags after removal", got)
	}
}

// Stock ORAS pushes an artifact and tags to a source that pushes to a push
// replica in another tenant; stock ORAS pulls by both tags from the replica
// with exact bytes, and a tag removed at the source stops resolving on the
// replica after the next push.
func TestReplicationPushesOCITagsWithStockORAS(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "oci-push-replica")
	defer done()
	const repo = "pushedimages"
	p.pushRepositories(repo, "oci")
	host := strings.TrimPrefix(p.base, "http://")
	private := t.TempDir()
	runs := 0
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	payload := bytes.Repeat([]byte("pushed OCI artifact\n"), 3000)
	if err := os.WriteFile(filepath.Join(private, "payload.txt"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	reference := func(tag string) string { return host + "/" + repo + "/app:" + tag }
	if out, err := run(p.sourceOwner, private, "push", reference("1.0"), "payload.txt:text/plain"); err != nil {
		t.Fatal("oras push", err, out)
	}
	if out, err := run(p.sourceOwner, private, "tag", reference("1.0"), "stable"); err != nil {
		t.Fatal("oras tag", err, out)
	}
	if got := p.push(repo); got["copied"] != 3 || got["tags"] != 2 {
		t.Fatal("first push", got)
	}
	pulls := 0
	pull := func(tag string) (string, error) {
		pulls++
		dir := filepath.Join(private, "pull", strconv.Itoa(pulls))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		out, err := run(p.replicaReader, dir, "pull", reference(tag))
		if err == nil {
			if got, readErr := os.ReadFile(filepath.Join(dir, "payload.txt")); readErr != nil || !bytes.Equal(got, payload) {
				t.Fatal("replica artifact differs", tag, readErr)
			}
		}
		return out, err
	}
	for _, tag := range []string{"1.0", "stable"} {
		if out, err := pull(tag); err != nil {
			t.Fatal("oras pull from the push replica", tag, err, out)
		}
	}

	// A tag removed at the source stops resolving after the next push.
	w := mavenHTTP(t, p.s, p.sourceOwner, http.MethodDelete, "/v2/"+repo+"/app/manifests/stable", "")
	if w.Code != 202 {
		t.Fatal("delete the source tag", w.Code, w.Body.String())
	}
	if got := p.push(repo); got["tags_removed"] != 1 {
		t.Fatal("tag removal push", got)
	}
	if out, err := pull("stable"); err == nil {
		t.Fatal("a tag removed at the source still resolves on the replica", out)
	}
	if out, err := pull("1.0"); err != nil {
		t.Fatal("the remaining tag no longer resolves", err, out)
	}
}
