//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// puppetRelease builds a module release archive.
func puppetRelease(t *testing.T, prefix string, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for name, body := range files {
		if err := archive.WriteHeader(&tar.Header{Name: prefix + "/" + name, Mode: 0o644, Size: int64(len(body)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil || compressed.Close() != nil {
		t.Fatal("archive", err)
	}
	return buffer.Bytes()
}

// puppetClient finds the stock puppet command: on PATH, or the project's
// OpenVox gems.
func puppetClient(t *testing.T) (string, []string) {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	gems := filepath.Join(root, ".cache/cratectl-openvox-gems")
	if _, err := os.Stat(filepath.Join(gems, "bin/puppet")); err == nil {
		ruby, err := exec.LookPath("ruby")
		if err != nil {
			t.Fatal("ruby for the project's OpenVox gems is required; integration never silently skips", err)
		}
		return filepath.Join(gems, "bin/puppet"), []string{"GEM_HOME=" + gems, "GEM_PATH=" + gems, "PATH=" + filepath.Dir(ruby) + ":/usr/bin:/bin"}
	}
	puppet, err := exec.LookPath("puppet")
	if err != nil {
		t.Fatal("stock puppet is required; integration never silently skips", err)
	}
	return puppet, []string{"PATH=" + filepath.Dir(puppet) + ":/usr/bin:/bin"}
}

// Stock curl publishes a module and its dependency to a hosted Puppet
// repository; stock puppet module install resolves the dependency through the
// Forge v3 API and installs both with their exact files. Republication,
// mismatched releases, reader uploads and anonymous reads are refused, and a
// denial of the dependency makes a fresh install fail.
func TestPuppetModuleRepositoryWithStockPuppet(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	puppet, env := puppetClient(t)
	p, done := newReplicationPair(t, "puppet-other")
	defer done()
	const repo = "forge"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.PuppetFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "puppet-reader")
	private := t.TempDir()
	forge := p.base + "/puppet/" + repo
	request := func(token, method, path string, body []byte) string {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--request", method}
		if token != "" {
			header := filepath.Join(private, token[:8]+".header")
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		if body != nil {
			file := filepath.Join(private, "upload.tar.gz")
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, forge+"/"+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	base := puppetRelease(t, "acme-base-1.0.0", map[string]string{
		"metadata.json":     `{"name": "acme-base", "version": "1.0.0", "author": "acme", "license": "Apache-2.0", "summary": "Owned base fixture", "source": "https://example.test/base", "dependencies": []}`,
		"manifests/init.pp": "class base {}\n",
	})
	motd := puppetRelease(t, "acme-motd-1.2.0", map[string]string{
		"metadata.json":     `{"name": "acme-motd", "version": "1.2.0", "author": "acme", "license": "Apache-2.0", "summary": "Owned motd fixture", "source": "https://example.test/motd", "dependencies": [{"name": "acme/base", "version_requirement": ">= 1.0.0 < 2.0.0"}]}`,
		"manifests/init.pp": "class motd {}\n",
		"files/motd.txt":    "Hello from a cratectl Puppet repository\n",
	})
	for path, body := range map[string][]byte{"v3/files/acme-base-1.0.0.tar.gz": base, "v3/files/acme-motd-1.2.0.tar.gz": motd} {
		if code := request(p.sourceOwner, "PUT", path, body); code != "201" {
			t.Fatal("publish", path, code)
		}
	}
	if code := request(p.sourceOwner, "PUT", "v3/files/acme-base-1.0.0.tar.gz", base); code != "409" {
		t.Fatal("republish", code)
	}
	if code := request(p.sourceOwner, "PUT", "v3/files/acme-base-2.0.0.tar.gz", base); code != "400" {
		t.Fatal("mismatched release accepted", code)
	}
	if code := request(reader, "PUT", "v3/files/acme-base-3.0.0.tar.gz", base); code != "403" {
		t.Fatal("reader publish", code)
	}
	if code := request("", "GET", "v3/releases?module=acme-motd", nil); code != "401" {
		t.Fatal("anonymous read", code)
	}
	installs := 0
	install := func(token string) (string, string, error) {
		installs++
		dir := filepath.Join(private, "install-"+strconv.Itoa(installs))
		target := filepath.Join(dir, "modules")
		var out bytes.Buffer
		cmd := exec.Command(puppet, "module", "install", "acme-motd", "--module_repository", forge, "--target-dir", target,
			"--confdir", filepath.Join(dir, "conf"), "--vardir", filepath.Join(dir, "var"), "--codedir", filepath.Join(dir, "code"),
			"--logdir", filepath.Join(dir, "log"), "--rundir", filepath.Join(dir, "run"), "--forge_authorization", "Bearer "+token)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C"}, env...)
		err := cmd.Run()
		return target, out.String(), err
	}
	target, out, err := install(reader)
	if err != nil {
		t.Fatal("puppet module install", err, out)
	}
	for path, want := range map[string]string{"motd/files/motd.txt": "Hello from a cratectl Puppet repository\n", "base/manifests/init.pp": "class base {}\n"} {
		if got, err := os.ReadFile(filepath.Join(target, path)); err != nil || string(got) != want {
			t.Fatal("installed file", path, err, string(got))
		}
	}

	// A denial of the dependency makes a fresh install fail.
	p.deny(repo, "v3/files/acme-base-1.0.0.tar.gz", crypt.Digest(base))
	if _, out, err := install(reader); err == nil || !strings.Contains(out, "acme-base") && !strings.Contains(out, "acme/base") {
		t.Fatal("installed a module whose dependency is denied, or failed for another reason", err, out)
	}
}
