//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock npm publishes a package and a dependent one to a source tenant and
// changes dist-tags; a replica in another tenant pulls the tarballs and the
// dist-tags, and stock npm installs and runs the dependent package from the
// replica. A tag added or removed at the source reaches the replica, the
// replica refuses publication, and a source denial of the dependency makes a
// fresh install fail.
func TestReplicationPullsNPMPackagesAndDistTagsWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "npm-replica")
	defer done()
	const repo = "npmpkgs"
	p.repositories(repo, "npm")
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
	version, _ := run(p.sourceOwner, private, "--version")
	t.Logf("stock npm %s", strings.TrimSpace(version))
	pkg := func(name, dependency, body string) string {
		dir := filepath.Join(private, "src", name)
		manifest := map[string]any{"name": name, "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl replication fixture"}
		if dependency != "" {
			manifest["dependencies"] = map[string]string{dependency: "^1.0.0"}
		}
		raw, _ := json.Marshal(manifest)
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "package.json"), raw, 0600) != nil || os.WriteFile(filepath.Join(dir, "index.js"), []byte(body), 0600) != nil {
			t.Fatal("package source", name, err)
		}
		return dir
	}
	words := pkg("replicated-words", "", "module.exports = 'Hello from a replica';\n")
	for _, dir := range []string{words, pkg("replicated-greeter", "replicated-words", "module.exports = () => require('replicated-words');\n")} {
		if out, err := run(p.sourceOwner, dir, "publish"); err != nil {
			t.Fatal("npm publish", dir, err, out)
		}
	}
	if out, err := run(p.sourceOwner, private, "dist-tag", "add", "replicated-words@1.0.0", "stable"); err != nil {
		t.Fatal("npm dist-tag add", err, out)
	}
	if got := p.replicate(repo); got["copied"] != 2 || got["tags"] != 3 {
		t.Fatal("first pass", got)
	}
	tags := func() map[string]string {
		t.Helper()
		w := nugetHTTP(t, p.s, p.replicaReader, http.MethodGet, "/npm/"+repo+"/replicated-words", nil, "")
		var packument struct {
			Tags map[string]string `json:"dist-tags"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &packument) != nil {
			t.Fatal("replica packument", w.Code, w.Body.String())
		}
		return packument.Tags
	}
	if got := tags(); got["latest"] != "1.0.0" || got["stable"] != "1.0.0" {
		t.Fatal("replica dist-tags", got)
	}
	installs := 0
	install := func() (string, error) {
		installs++
		app := filepath.Join(private, "app", strconv.Itoa(installs))
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600) != nil {
			t.Fatal("app", err)
		}
		out, err := run(p.replicaReader, app, "install", "replicated-greeter")
		if err != nil {
			return out, err
		}
		cmd := exec.Command(node, "-e", "process.stdout.write(require('replicated-greeter')())")
		cmd.Dir = app
		said, err := cmd.CombinedOutput()
		if err != nil || string(said) != "Hello from a replica" {
			t.Fatal("installed package from the replica", err, string(said))
		}
		return out, nil
	}
	if out, err := install(); err != nil {
		t.Fatal("npm install from the replica", err, out)
	}
	if out, err := run(p.replicaAdmin, words, "publish"); err == nil {
		t.Fatal("publish to a replica accepted", out)
	}

	// Removing a tag at the source removes it from the replica.
	if out, err := run(p.sourceOwner, private, "dist-tag", "rm", "replicated-words", "stable"); err != nil {
		t.Fatal("npm dist-tag rm", err, out)
	}
	if got := p.replicate(repo); got["tags_removed"] != 1 {
		t.Fatal("tag removal pass", got)
	}
	if got := tags(); got["stable"] != "" || got["latest"] != "1.0.0" {
		t.Fatal("replica dist-tags after removal", got)
	}

	// A source denial of the dependency withdraws it from the replica.
	path := store.NPMPath("replicated-words", "1.0.0")
	p.deny(repo, path, p.artifacts(repo)[path])
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := install(); err == nil {
		t.Fatal("installed a package whose dependency was withdrawn at the source", out)
	}
}
