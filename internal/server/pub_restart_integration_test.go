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

// Stock dart against a real cratectld process: a package upload cut off
// midway publishes nothing; after a full publication the daemon is killed
// and restarted, and stock dart resolves the newest version and runs an
// application against it, while republishing a version is refused.
func TestPubSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	const tenant, repo = "pub-process", "dartpkgs"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-pub")
	if code, out := f.request("POST", "/api/v1/repositories", "pub-process-repository", map[string]any{"name": repo, "format": "pub", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Pub repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "pub-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	hosted := reclaimPublicURL + "/pub/" + repo
	private := t.TempDir()
	caches := 0
	run := func(token, dir string, fresh bool, args ...string) (string, error) {
		t.Helper()
		cache := filepath.Join(private, "pub-cache")
		if fresh {
			caches++
			cache = filepath.Join(private, fmt.Sprintf("pub-cache-%d", caches))
		}
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + cache,
			"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(token, dir string, fresh bool, args ...string) string {
		t.Helper()
		out, err := run(token, dir, fresh, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	must(f.admin, private, false, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	words := func(version, salutation string) string {
		dir := filepath.Join(private, "src", "words-"+version+"-"+crypt.Digest([]byte(salutation))[:6])
		write(dir, map[string]string{
			"pubspec.yaml": "name: words\nversion: " + version + "\ndescription: An owned cratectl qualification package that exercises daemon restarts.\n" +
				"repository: https://example.test/words\npublish_to: " + hosted + "\nenvironment:\n  sdk: ^3.0.0\n",
			"LICENSE":        "Owned test fixture; no rights are granted.\n",
			"README.md":      "# words\n\nAn owned cratectl qualification package.\n",
			"CHANGELOG.md":   "## " + version + "\n\n- Qualification release.\n",
			"lib/words.dart": "/// The salutation.\nString salutation() => '" + salutation + "';\n",
		})
		return dir
	}
	if out := must(f.admin, words("1.0.0", "Hello from 1.0.0"), false, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
		t.Fatal("publish 1.0.0", out)
	}
	versions := func() []string {
		t.Helper()
		code, raw := f.hosted("GET", "/pub/"+repo+"/api/packages/words", nil)
		var listing struct{ Versions []struct{ Version string } }
		if code != 200 || json.Unmarshal(raw, &listing) != nil {
			t.Fatal("listing", code, string(raw))
		}
		out := []string{}
		for _, v := range listing.Versions {
			out = append(out, v.Version)
		}
		return out
	}

	// An upload cut off midway publishes nothing.
	payload := bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0x00}, 2048)
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /pub/%s/api/packages/versions/upload HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Type: multipart/form-data; boundary=cut\r\nContent-Length: %d\r\n\r\n--cut\r\nContent-Disposition: form-data; name=\"file\"; filename=\"package.tar.gz\"\r\nContent-Type: application/octet-stream\r\n\r\n",
		repo, f.admin, len(payload)+4096)
	conn.Write(payload[:len(payload)/2])
	conn.Close()
	if got := versions(); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("an interrupted upload published a version", got)
	}

	// A full publication, then the daemon restarts.
	if out := must(f.admin, words("1.1.0", "Hello from 1.1.0"), false, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
		t.Fatal("publish 1.1.0", out)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-pub-restarted")
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  words: ^1.0.0\n",
		"bin/app.dart": "import 'package:words/words.dart';\n\nvoid main() => print(salutation());\n",
	})
	must(f.admin, private, false, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	if out, err := run(reader, app, true, "pub", "get"); err != nil {
		t.Fatal("pub get after restart", err, out)
	}
	if out, err := run(reader, app, false, "run", "bin/app.dart"); err != nil || strings.TrimSpace(out) != "Hello from 1.1.0" {
		t.Fatal("run after restart", err, out)
	}
	if out, err := run(f.admin, words("1.1.0", "Replaced"), false, "pub", "publish", "--force"); err == nil && strings.Contains(out, "Published") {
		t.Fatal("a published version was replaced after restart", out)
	}
}
