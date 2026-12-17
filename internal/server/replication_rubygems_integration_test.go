//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock gem builds and pushes a library and a dependent gem to a source
// tenant; a replica in another tenant pulls them, and stock gem installs the
// dependent gem with its dependency from the replica and runs it. The
// replica refuses pushes, and a source denial of the library makes a fresh
// install fail.
func TestReplicationPullsRubyGemsWithStockGem(t *testing.T) {
	replicationRubyGemsJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsRubyGemsWithStockGem(t *testing.T) {
	replicationRubyGemsJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesRubyGemsWithStockGem(t *testing.T) {
	replicationRubyGemsJourney(t, true, false)
}

func replicationRubyGemsJourney(t *testing.T, push, installations bool) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "gems-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "gems"
	p.replicaRepositories(repo, store.RubyGemsFormat)
	host, replicaHost := p.base+"/rubygems/"+repo, p.rbase+"/rubygems/"+repo
	source := func(token string) string {
		u, err := url.Parse(replicaHost + "/")
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("reader", token)
		return u.String()
	}
	private := t.TempDir()
	env := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
	}
	for user, token := range map[string]string{"source": p.sourceOwner, "replica": p.replicaAdmin} {
		home := filepath.Join(private, "home", user)
		for _, dir := range []string{filepath.Join(home, ".gem"), filepath.Join(private, "tmp")} {
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(home, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(gemTool, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env(user), dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run("source", private, "--version")
	t.Logf("stock gem %s", strings.TrimSpace(version))
	gems := map[string][]byte{}
	build := func(name, body, spec string) {
		t.Helper()
		dir := filepath.Join(private, "source", name)
		for file, text := range map[string]string{"lib/" + name + ".rb": body, name + ".gemspec": spec} {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(text), 0600) != nil {
				t.Fatal("gem source", path, err)
			}
		}
		if out, err := run("source", dir, "build", name+".gemspec"); err != nil {
			t.Fatal("gem build", name, err, out)
		}
		file := filepath.Join(dir, name+"-1.0.0.gem")
		if out, err := run("source", private, "push", file, "--host", host); err != nil {
			t.Fatal("gem push", name, err, out)
		}
		gems[name] = mustRead(t, file)
	}
	build("words", "module Words\n  def self.hello\n    \"Hello from a replica\"\n  end\nend\n", `Gem::Specification.new do |s|
  s.name = "words"; s.version = "1.0.0"; s.summary = "Replicated words"; s.authors = ["Owned platform"]
  s.files = ["lib/words.rb"]; s.license = "MIT"
end
`)
	build("greeter", "require \"words\"\nmodule Greeter\n  def self.greet\n    Words.hello\n  end\nend\n", `Gem::Specification.new do |s|
  s.name = "greeter"; s.version = "1.0.0"; s.summary = "Replicated greeter"; s.authors = ["Owned platform"]
  s.files = ["lib/greeter.rb"]; s.license = "MIT"
  s.add_runtime_dependency "words", "~> 1.0"
end
`)
	if got := p.sync(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	installs := 0
	install := func() (string, error) {
		installs++
		user := "reader" + strings.Repeat("x", installs)
		if err := os.MkdirAll(filepath.Join(private, "home", user), 0700); err != nil {
			t.Fatal(err)
		}
		out, err := run(user, private, "install", "greeter", "--remote", "--clear-sources", "--source", source(p.replicaReader), "--no-document")
		if err != nil {
			return out, err
		}
		cmd := exec.Command(ruby, "-e", `require "greeter"; print Greeter.greet`)
		cmd.Env = env(user)
		said, err := cmd.CombinedOutput()
		if err != nil || string(said) != "Hello from a replica" {
			t.Fatal("installed gem from the replica", err, string(said))
		}
		return out, nil
	}
	if out, err := install(); err != nil {
		t.Fatal("gem install from the replica", err, out)
	}
	if out, err := run("replica", private, "push", filepath.Join(private, "source", "words", "words-1.0.0.gem"), "--host", replicaHost); err == nil {
		t.Fatal("push to a replica accepted", out)
	}

	// A source denial of the library withdraws it from the replica.
	path := ""
	for p2, digest := range p.artifacts(repo) {
		if digest == crypt.Digest(gems["words"]) {
			path = p2
		}
	}
	if path == "" {
		t.Fatal("source does not hold the pushed words gem")
	}
	p.deny(repo, path, crypt.Digest(gems["words"]))
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := install(); err == nil {
		t.Fatal("installed a gem whose dependency was withdrawn at the source", out)
	}
}
