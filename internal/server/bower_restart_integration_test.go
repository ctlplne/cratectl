//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock bower 1.8.14 and git against a real cratectld process: an upload cut
// off midway publishes no version; after a full publication the daemon is
// killed and restarted, and stock bower resolves the newest version with its
// exact files, while replacing a published version is refused.
func TestBowerSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to run bower; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	bowerCLI := filepath.Join(root, ".cache/cratectl-bower-1.8.14/node_modules/bower/bin/bower")
	if _, err := os.Stat(bowerCLI); err != nil {
		t.Fatal("stock bower 1.8.14 is required at", bowerCLI, err)
	}
	const tenant, repo = "bower-process", "components"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-bower")
	if code, out := f.request("POST", "/api/v1/repositories", "bower-process-repository", map[string]any{"name": repo, "format": "bower", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Bower repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "bower-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	version := func(v, body string) []byte {
		return bowerTarball(t, map[string]string{"greet-" + v + "/bower.json": `{"name":"greet","main":"greet.js"}`, "greet-" + v + "/greet.js": body})
	}
	publish := func(v string, body []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", "/bower/"+repo+"/greet/"+v+".tar.gz", body)
		return code
	}
	if code := publish("1.0.0", version("1.0.0", "module.exports = 'greet 1.0.0'\n")); code != 201 {
		t.Fatal("publish 1.0.0", code)
	}
	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	install := func(want bool, constraint string) string {
		t.Helper()
		home := t.TempDir()
		app := filepath.Join(home, "app")
		if err := os.MkdirAll(app, 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine 127.0.0.1 login bower password "+reader+"\n"), 0o600)
		registry := "http://bower:" + url.QueryEscape(reader) + "@" + host + "/bower/" + repo
		rc, _ := json.Marshal(map[string]any{"registry": map[string]any{"search": []string{registry}}, "interactive": false, "storage": map[string]string{"packages": filepath.Join(home, "cache")}})
		os.WriteFile(filepath.Join(app, ".bowerrc"), rc, 0o600)
		os.WriteFile(filepath.Join(app, "bower.json"), []byte(`{"name":"app","dependencies":{"greet":"`+constraint+`"}}`), 0o600)
		var out bytes.Buffer
		cmd := exec.Command(node, bowerCLI, "install", "--config.interactive=false")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("bower install", constraint, err, out.String())
		}
		got, _ := os.ReadFile(filepath.Join(app, "bower_components", "greet", "greet.js"))
		return string(got)
	}
	if got := install(true, "^1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("install 1.0.0", got)
	}

	// An upload cut off midway publishes nothing.
	partial := version("1.1.0", "module.exports = 'greet 1.1.0'\n")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /bower/%s/greet/1.1.0.tar.gz HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", repo, host, f.admin, len(partial))
	conn.Write(partial[:len(partial)/2])
	conn.Close()
	if got := install(true, "^1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("an interrupted upload published a version", got)
	}
	install(false, "~1.1.0")

	// A full publication, then the daemon restarts.
	v110 := version("1.1.0", "module.exports = 'greet 1.1.0'\n")
	if code := publish("1.1.0", v110); code != 201 {
		t.Fatal("publish 1.1.0", code)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-bower-restarted")
	if got := install(true, "^1.0.0"); got != "module.exports = 'greet 1.1.0'\n" {
		t.Fatal("install after restart", got)
	}
	if got := install(true, "~1.0.0"); got != "module.exports = 'greet 1.0.0'\n" {
		t.Fatal("the earlier version after restart", got)
	}
	if code, raw := f.hosted("GET", "/bower/"+repo+"/greet/1.1.0.tar.gz", nil); code != 200 || !bytes.Equal(raw, v110) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code := publish("1.1.0", version("1.1.0", "module.exports = 'replaced'\n")); code != 409 {
		t.Fatal("a published version was replaced after restart", code)
	}
}
