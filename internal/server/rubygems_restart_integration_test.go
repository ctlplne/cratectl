//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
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

// Stock gem against a real cratectld process: a push cut off midway leaves
// no gem; a full push then installs; after the daemon is killed and
// restarted, stock gem installs both versions with the same bytes, directly
// and through a group over the repository, and the repeated push of a
// published version is still refused.
func TestRubyGemsSurviveDaemonRestartAndInterruptedPush(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	const tenant = "gems-process"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-gems")
	if code, out := f.request("POST", "/api/v1/repositories", "gems-process-repository", map[string]any{"name": "gems", "format": "rubygems", "mode": "hosted"}); code != 0 {
		t.Fatal("create the RubyGems repository", string(out))
	}
	if code, out := f.request("POST", "/api/v1/repositories", "gems-process-group", map[string]any{"name": "gems-all", "format": "rubygems", "mode": "group",
		"settings": map[string]any{"members": []string{"gems"}}}); code != 0 {
		t.Fatal("create the RubyGems group", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "gems-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	host := reclaimPublicURL + "/rubygems/gems"
	homes := 0
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		homes++
		home := filepath.Join(private, fmt.Sprintf("home-%d", homes))
		if err := os.MkdirAll(filepath.Join(home, ".gem"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+f.admin+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(gemTool, args...)
		cmd.Env = []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + private, "LANG=C.UTF-8",
			"NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	build := func(version, greeting string) string {
		t.Helper()
		dir := filepath.Join(private, "words-"+version)
		files := map[string]string{
			"lib/words.rb": "module Words\n  def self.hello\n    \"" + greeting + "\"\n  end\nend\n",
			"words.gemspec": `Gem::Specification.new do |s|
  s.name = "words"; s.version = "` + version + `"; s.summary = "Owned words"; s.authors = ["Owned platform"]
  s.files = ["lib/words.rb"]; s.license = "MIT"; s.required_ruby_version = ">= 2.3"
end
`,
		}
		for name, body := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644) != nil {
				t.Fatal("gem source", err)
			}
		}
		if out, err := run(dir, "build", "words.gemspec"); err != nil {
			t.Fatal("gem build", err, out)
		}
		return filepath.Join(dir, "words-"+version+".gem")
	}
	sourceOf := func(repo string) string {
		u, _ := url.Parse(reclaimPublicURL + "/rubygems/" + repo + "/")
		u.User = url.UserPassword("reader", reader)
		return u.String()
	}
	source := func() string { return sourceOf("gems") }
	install := func(version string) (string, error) {
		return run(private, "install", "words", "-v", version, "--remote", "--clear-sources", "--source", source(), "--no-document")
	}
	first, second := build("1.0.0", "Hello from 1.0.0"), build("1.1.0", "Hello from 1.1.0")
	if out, err := run(private, "push", first, "--host", host); err != nil {
		t.Fatal("gem push 1.0.0", err, out)
	}

	// A push cut off midway leaves no gem.
	data, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /rubygems/gems/api/v1/gems HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", f.admin, len(data))
	conn.Write(data[:len(data)/2])
	conn.Close()
	if code, _ := f.hosted("GET", "/rubygems/gems/gems/words-1.1.0.gem", nil); code != 404 {
		t.Fatal("an interrupted push made a gem visible", code)
	}
	if out, err := install("1.1.0"); err == nil {
		t.Fatal("installed an interrupted push", out)
	}

	// A full push, then the daemon restarts.
	if out, err := run(private, "push", second, "--host", host); err != nil {
		t.Fatal("gem push 1.1.0", err, out)
	}
	_, before := f.hosted("GET", "/rubygems/gems/gems/words-1.1.0.gem", nil)
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-gems-restarted")
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if out, err := install(v); err != nil || !strings.Contains(out, "words-"+v) {
			t.Fatal("gem install after restart", v, err, out)
		}
	}
	if code, after := f.hosted("GET", "/rubygems/gems/gems/words-1.1.0.gem", nil); code != 200 || !bytes.Equal(after, before) || !bytes.Equal(after, data) {
		t.Fatal("the restarted daemon changed the gem's bytes", code)
	}
	if out, err := run(private, "install", "words", "-v", "1.1.0", "--remote", "--clear-sources", "--source", sourceOf("gems-all"), "--no-document"); err != nil || !strings.Contains(out, "words-1.1.0") {
		t.Fatal("gem install through the group after restart", err, out)
	}
	if code, after := f.hosted("GET", "/rubygems/gems-all/gems/words-1.1.0.gem", nil); code != 200 || !bytes.Equal(after, data) {
		t.Fatal("the group after restart served other bytes", code)
	}
	if out, err := run(private, "push", build("1.1.0", "Replaced"), "--host", host); err == nil {
		t.Fatal("a published version was replaced after restart", out)
	}
}
