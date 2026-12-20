//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Stock puppet against a real cratectld process: a module release upload cut
// off midway publishes nothing; after a full publication the daemon is
// killed and restarted, and stock puppet module install installs the newest
// release with its dependency and the earlier release by its exact version,
// with the stored bytes intact, while a release is refused at another
// coordinate and with other bytes.
func TestPuppetSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	puppet, env := puppetClient(t)
	const tenant, repo = "puppet-process", "forge"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-puppet")
	if code, out := f.request("POST", "/api/v1/repositories", "puppet-process-repository", map[string]any{"name": repo, "format": "puppet", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Puppet repository", string(out))
	}
	reader := processReader(t, f, tenant, "puppet-reader")
	release := func(name, version, motd string, dependencies string) []byte {
		files := map[string]string{
			"metadata.json":     `{"name": "acme-` + name + `", "version": "` + version + `", "author": "acme", "license": "Apache-2.0", "summary": "Owned ` + name + ` fixture", "source": "https://example.test/` + name + `", "dependencies": [` + dependencies + `]}`,
			"manifests/init.pp": "class " + name + " {}\n",
		}
		if motd != "" {
			files["files/motd.txt"] = motd
		}
		return puppetRelease(t, "acme-"+name+"-"+version, files)
	}
	base := release("base", "1.0.0", "", "")
	dependency := `{"name": "acme/base", "version_requirement": ">= 1.0.0 < 2.0.0"}`
	motd10 := release("motd", "1.0.0", "Hello from motd 1.0.0\n", dependency)
	motd11 := release("motd", "1.1.0", "Hello from motd 1.1.0\n", dependency)
	put := func(file string, body []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", "/puppet/"+repo+"/v3/files/"+file, body)
		return code
	}
	for file, body := range map[string][]byte{"acme-base-1.0.0.tar.gz": base, "acme-motd-1.0.0.tar.gz": motd10} {
		if code := put(file, body); code != 201 {
			t.Fatal("publish", file, code)
		}
	}
	releases := func() string {
		t.Helper()
		code, raw := f.hosted("GET", "/puppet/"+repo+"/v3/releases?module=acme-motd", nil)
		if code != 200 {
			t.Fatal("releases", code, string(raw))
		}
		return string(raw)
	}

	// A release upload cut off midway publishes nothing.
	interruptUpload(t, f, "/puppet/"+repo+"/v3/files/acme-motd-1.1.0.tar.gz", motd11)
	if listed := releases(); strings.Contains(listed, `"1.1.0"`) || !strings.Contains(listed, `"1.0.0"`) {
		t.Fatal("an interrupted upload listed a release", listed)
	}

	// A full publication, then the daemon restarts.
	if code := put("acme-motd-1.1.0.tar.gz", motd11); code != 201 {
		t.Fatal("publish 1.1.0", code)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-puppet-restarted")

	private := t.TempDir()
	installs := 0
	install := func(args ...string) string {
		t.Helper()
		installs++
		dir := filepath.Join(private, "install-"+strconv.Itoa(installs))
		target := filepath.Join(dir, "modules")
		var out bytes.Buffer
		cmd := exec.Command(puppet, append([]string{"module", "install", "acme-motd", "--module_repository", reclaimPublicURL + "/puppet/" + repo, "--target-dir", target,
			"--confdir", filepath.Join(dir, "conf"), "--vardir", filepath.Join(dir, "var"), "--codedir", filepath.Join(dir, "code"),
			"--logdir", filepath.Join(dir, "log"), "--rundir", filepath.Join(dir, "run"), "--forge_authorization", "Bearer " + reader}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C"}, env...)
		if err := cmd.Run(); err != nil {
			t.Fatal("puppet module install", args, err, out.String())
		}
		return target
	}
	target := install()
	for path, want := range map[string]string{"motd/files/motd.txt": "Hello from motd 1.1.0\n", "base/manifests/init.pp": "class base {}\n"} {
		if got, err := os.ReadFile(filepath.Join(target, path)); err != nil || string(got) != want {
			t.Fatal("installed file after the restart", path, err, string(got))
		}
	}
	target = install("--version", "1.0.0")
	if got, err := os.ReadFile(filepath.Join(target, "motd/files/motd.txt")); err != nil || string(got) != "Hello from motd 1.0.0\n" {
		t.Fatal("the earlier release by its version", err, string(got))
	}
	if code, raw := f.hosted("GET", "/puppet/"+repo+"/v3/files/acme-motd-1.1.0.tar.gz", nil); code != 200 || !bytes.Equal(raw, motd11) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code := put("acme-base-2.0.0.tar.gz", base); code != 400 {
		t.Fatal("a release was accepted at another coordinate", code)
	}
	if code := put("acme-motd-1.1.0.tar.gz", release("motd", "1.1.0", "Other bytes\n", dependency)); code != 409 {
		t.Fatal("a published release took other bytes", code)
	}
}
