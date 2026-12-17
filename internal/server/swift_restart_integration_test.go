//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock SwiftPM against a real cratectld process: a release publication cut
// off midway lists no release; after a full publication the daemon is killed
// and restarted, and stock SwiftPM resolves the newest release, builds and
// runs an application against it, while republishing a release is refused.
func TestSwiftSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	const tenant, repo = "swift-process", "swiftpkgs"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-swift")
	if code, out := f.request("POST", "/api/v1/repositories", "swift-process-repository", map[string]any{"name": repo, "format": "swift", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Swift repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "swift-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	registry := reclaimPublicURL + "/swift/" + repo + "/"
	private := t.TempDir()
	tokens := map[string]string{"admin": f.admin, "reader": reader}
	home := func(user string) string { return filepath.Join(private, "home", user) }
	global := func(user string) []string {
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home(user), ".netrc"), "--config-path", filepath.Join(home(user), "config"),
			"--security-path", filepath.Join(home(user), "security"), "--cache-path", filepath.Join(home(user), "cache")}
	}
	runSwift := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home(user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	// Stock login refuses a non-HTTPS registry URL, so write what login
	// records for a token credential.
	for user, token := range tokens {
		config, _ := json.Marshal(map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registry, "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}})
		if os.MkdirAll(filepath.Join(home(user), "config"), 0o700) != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0o700) != nil ||
			os.WriteFile(filepath.Join(home(user), "config", "registries.json"), config, 0o600) != nil ||
			os.WriteFile(filepath.Join(home(user), ".netrc"), []byte("machine 127.0.0.1 login token password "+token+"\n"), 0o600) != nil {
			t.Fatal("registry credential configuration")
		}
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o700); err != nil || os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600) != nil {
				t.Fatal("package source", file, err)
			}
		}
	}
	words := func(version, greeting string) string {
		dir := filepath.Join(private, "source", "Words-"+version+"-"+crypt.Digest([]byte(greeting))[:6])
		write(dir, map[string]string{
			"Package.swift":             "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n",
			"Sources/Words/Words.swift": "public let salutation = \"" + greeting + "\"\n",
		})
		return dir
	}
	publish := func(version, greeting string) (string, error) {
		scratch := filepath.Join(private, "scratch", version+"-"+crypt.Digest([]byte(greeting))[:6])
		if err := os.MkdirAll(scratch, 0o700); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{"package-registry"}, global("admin")...), "publish", "example.words", version, "--url", registry, "--scratch-directory", scratch, "--allow-insecure-http")
		return runSwift("admin", words(version, greeting), args...)
	}
	if out, err := publish("1.0.0", "Hello from 1.0.0"); err != nil {
		t.Fatal("publish 1.0.0", err, out)
	}
	releases := func() string {
		t.Helper()
		code, raw := f.hosted("GET", "/swift/"+repo+"/example/words", nil)
		var out struct {
			Releases map[string]any `json:"releases"`
		}
		if code != 200 || json.Unmarshal(raw, &out) != nil {
			t.Fatal("releases", code, string(raw))
		}
		keys := []string{}
		for version := range out.Releases {
			keys = append(keys, version)
		}
		return strings.Join(keys, ",")
	}

	// A publication cut off midway lists no release.
	body := bytes.Repeat([]byte("PK"), 4096)
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /swift/%s/example/words/1.1.0 HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nAccept: application/vnd.swift.registry.v1+json\r\nContent-Type: multipart/form-data; boundary=cut\r\nContent-Length: %d\r\n\r\n--cut\r\nContent-Disposition: form-data; name=\"source-archive\"\r\nContent-Type: application/zip\r\n\r\n",
		repo, f.admin, len(body)+4096)
	conn.Write(body[:len(body)/2])
	conn.Close()
	if got := releases(); got != "1.0.0" {
		t.Fatal("an interrupted publication listed a release", got)
	}

	// A full publication, then the daemon restarts.
	if out, err := publish("1.1.0", "Hello from 1.1.0"); err != nil {
		t.Fatal("publish 1.1.0", err, out)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-swift-restarted")
	app := filepath.Join(private, "source", "App")
	write(app, map[string]string{
		"Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n" +
			"  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
		"Sources/App/main.swift": "import Words\nprint(salutation)\n",
	})
	if out, err := runSwift("reader", app, append(append([]string{"package"}, global("reader")...), "resolve")...); err != nil {
		t.Fatal("resolve after restart", err, out)
	}
	if out, err := runSwift("reader", app, append(append([]string{"run"}, global("reader")...), "App")...); err != nil || !strings.Contains(out, "Hello from 1.1.0") {
		t.Fatal("run after restart", err, out)
	}
	if out, err := publish("1.1.0", "Replaced"); err == nil {
		t.Fatal("a published release was replaced after restart", out)
	}
}
