//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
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

// A RubyGems proxy is a replication source of the gems it cached (ADR
// 0197): stock gem installs greeter with words through a proxy of an origin,
// a hosted replica in another tenant pulls the two cached archives at their
// hosted paths, and stock gem installs greeter from the replica and runs it.
// A gem the origin holds but no client fetched through the proxy stays
// away, and a denial at the proxy withdraws words from the replica.
func TestReplicationPullsRubyGemsProxyGemsWithStockGem(t *testing.T) {
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "gems-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "gems-origin", "gems-mirror", "gems-edge"
	originURL := p.base + "/rubygems/" + origin + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/gems-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: mirror, Format: store.RubyGemsFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "gems-origin"},
			// A cratectl origin marks downloads no-store.
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	reader := provisionReader(t, p, "gems-proxy-reader")
	private := t.TempDir()
	env := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
	}
	if err := os.MkdirAll(filepath.Join(private, "home", "source", ".gem"), 0700); err != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0700) != nil ||
		os.WriteFile(filepath.Join(private, "home", "source", ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+p.sourceOwner+"\n"), 0600) != nil {
		t.Fatal("gem home", err)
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
	build := func(name, body, extra string) {
		t.Helper()
		dir := filepath.Join(private, "source", name)
		spec := "Gem::Specification.new do |s|\n  s.name = \"" + name + "\"; s.version = \"1.0.0\"; s.summary = \"Proxied " + name + "\"; s.authors = [\"Owned platform\"]\n" +
			"  s.files = [\"lib/" + name + ".rb\"]; s.license = \"MIT\"\n" + extra + "end\n"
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
		if out, err := run("source", private, "push", file, "--host", p.base+"/rubygems/"+origin); err != nil {
			t.Fatal("gem push", name, err, out)
		}
		gems[name] = mustRead(t, file)
	}
	build("words", "module Words\n  def self.hello\n    \"Hello through a proxy\"\n  end\nend\n", "")
	build("greeter", "require \"words\"\nmodule Greeter\n  def self.greet\n    Words.hello\n  end\nend\n", "  s.add_runtime_dependency \"words\", \"~> 1.0\"\n")
	build("unread", "module Unread\nend\n", "")
	installs := 0
	install := func(base, token string) (string, error) {
		t.Helper()
		installs++
		user := "reader" + strings.Repeat("x", installs)
		if err := os.MkdirAll(filepath.Join(private, "home", user), 0700); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("reader", token)
		out, err := run(user, private, "install", "greeter", "--remote", "--clear-sources", "--source", u.String(), "--no-document")
		if err != nil {
			return out, err
		}
		cmd := exec.Command(ruby, "-e", `require "greeter"; print Greeter.greet`)
		cmd.Env = env(user)
		said, err := cmd.CombinedOutput()
		if err != nil || string(said) != "Hello through a proxy" {
			t.Fatal("installed greeter", err, string(said))
		}
		return out, nil
	}
	if out, err := install(p.base+"/rubygems/"+mirror, reader); err != nil {
		t.Fatal("gem install through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass from the proxy", got)
	}
	for name, data := range gems {
		w := nugetHTTP(t, p.rs, p.replicaReader, "GET", "/rubygems/"+edge+"/gems/"+name+"-1.0.0.gem", nil, "")
		if name == "unread" {
			if w.Code != 404 {
				t.Fatal("a gem no client fetched through the proxy reached the replica", w.Code)
			}
			continue
		}
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
			t.Fatal("replicated gem bytes", name, w.Code)
		}
	}
	if out, err := install(p.rbase+"/rubygems/"+edge, p.replicaReader); err != nil {
		t.Fatal("gem install from the replica of the proxy", err, out)
	}

	// A denial at the proxy withdraws words from the replica.
	words := rubygem.PinnedPath(rubygem.NameTuple{Name: "words", Version: "1.0.0"}, crypt.Digest(gems["words"]))
	if _, err := p.s.DB.ArtifactState(context.Background(), p.source, mirror, words); err != nil {
		t.Fatal("the proxy did not cache words at its pinned locator", words, err)
	}
	if feed := p.artifacts(mirror); len(feed) != 2 || feed["gems/words-1.0.0.gem"] != crypt.Digest(gems["words"]) {
		t.Fatal("the proxy's feed did not name its cached gems at their hosted paths", feed)
	}
	p.deny(mirror, words, crypt.Digest(gems["words"]))
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := install(p.rbase+"/rubygems/"+edge, p.replicaReader); err == nil {
		t.Fatal("installed greeter from the replica after words was denied at the proxy", out)
	}
}
