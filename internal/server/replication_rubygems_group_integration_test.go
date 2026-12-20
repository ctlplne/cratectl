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

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A RubyGems group is a replication source (ADR 0202). Both hosted members
// push words 1.0.0 with different bytes; the lower member also pushes words
// 1.1.0 and greeter, which depends on words. The group's feed names only the
// owners' archives, team's words 1.0.0 and shared's greeter 1.0.0, whole and
// a page at a time; a replica in another tenant copies exactly those, stock
// gem installs greeter with the owner's words from it, a second pass changes
// nothing, and a denial at the owner withdraws words so a fresh install
// fails.
func TestReplicationPullsRubyGemsGroupGemsWithStockGem(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "gems-group-replica", false, false)
	defer done()
	const team, shared, group, edge = "gems-team", "gems-shared", "gems-all", "gems-edge"
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: team, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: group, Format: store.RubyGemsFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{team, shared}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + group + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	private := t.TempDir()
	run := func(home, dir, tool string, args ...string) (string, error) {
		t.Helper()
		for _, path := range []string{home, dir} {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + private, "LANG=C.UTF-8",
			"NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems")}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(home, dir, tool string, args ...string) string {
		t.Helper()
		out, err := run(home, dir, tool, args...)
		if err != nil {
			t.Fatal(filepath.Base(tool), args, err, out)
		}
		return out
	}
	publisher := filepath.Join(private, "publisher")
	if err := os.MkdirAll(filepath.Join(publisher, ".gem"), 0o700); err != nil ||
		os.WriteFile(filepath.Join(publisher, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+p.sourceOwner+"\n"), 0o600) != nil {
		t.Fatal("publisher credentials", err)
	}
	publish := func(repo, name, version, word string) {
		t.Helper()
		dir := filepath.Join(private, "source", repo, name+"-"+version)
		files := map[string]string{}
		if name == "greeter" {
			files["lib/greeter.rb"] = "require \"words\"\nmodule Greeter\n  def self.greet(name)\n    \"#{Words.hello}, #{name}!\"\n  end\nend\n"
			files["greeter.gemspec"] = `Gem::Specification.new do |s|
  s.name = "greeter"; s.version = "` + version + `"; s.summary = "Owned greeter"; s.authors = ["Owned platform"]
  s.files = ["lib/greeter.rb"]; s.license = "MIT"
  s.add_runtime_dependency "words", "~> 1.0"
end
`
		} else {
			files["lib/words.rb"] = "module Words\n  def self.hello\n    \"" + word + "\"\n  end\nend\n"
			files["words.gemspec"] = `Gem::Specification.new do |s|
  s.name = "words"; s.version = "` + version + `"; s.summary = "Owned words in ` + repo + `"; s.authors = ["Owned platform"]
  s.files = ["lib/words.rb"]; s.license = "MIT"
end
`
		}
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, []byte(body), 0o600) != nil {
				t.Fatal("gem source", path, err)
			}
		}
		must(publisher, dir, gemTool, "build", name+".gemspec")
		if out := must(publisher, dir, gemTool, "push", filepath.Join(dir, name+"-"+version+".gem"), "--host", p.base+"/rubygems/"+repo); !strings.Contains(out, "Successfully registered gem") {
			t.Fatal("gem push", repo, name, version, out)
		}
	}
	publish(team, "words", "1.0.0", "Hello")
	publish(shared, "words", "1.0.0", "Howdy")
	publish(shared, "words", "1.1.0", "Howdy")
	publish(shared, "greeter", "1.0.0", "")

	// The group's feed names the owners' archives only, whole or a page at
	// a time: never shared's copy of words, which team owns.
	words, greeter := "gems/words-1.0.0.gem", "gems/greeter-1.0.0.gem"
	teamFiles, sharedFiles := p.artifacts(team), p.artifacts(shared)
	if teamFiles[words] == "" || teamFiles[words] == sharedFiles[words] || sharedFiles["gems/words-1.1.0.gem"] == "" {
		t.Fatal("the members' archives were meant to differ", teamFiles, sharedFiles)
	}
	owned := map[string]string{words: teamFiles[words], greeter: sharedFiles[greeter]}
	whole, paged := p.feedPages(group, store.ReplicationPageLimit), p.feedPages(group, 1)
	if len(whole) != 2 || len(paged) != 2 {
		t.Fatal("the group's feed does not name the two owned archives", whole, paged)
	}
	for n, e := range whole {
		if e.State != "present" || owned[e.Path] == "" || e.Digest != owned[e.Path] || paged[n].Path != e.Path || paged[n].Digest != e.Digest {
			t.Fatal("the group's feed names an archive its owner does not hold", n, e, paged[n], owned)
		}
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass copies the owners' two archives", got)
	}
	installs := 0
	install := func() (string, error) {
		t.Helper()
		installs++
		home := filepath.Join(private, "consumer", strings.Repeat("x", installs))
		source, err := url.Parse(p.rbase + "/rubygems/" + edge + "/")
		if err != nil {
			t.Fatal(err)
		}
		source.User = url.UserPassword("reader", p.replicaReader)
		out, err := run(home, private, gemTool, "install", "greeter", "--remote", "--clear-sources", "--source", source.String(), "--no-document")
		if err != nil {
			return out, err
		}
		return run(home, private, ruby, "-e", `require "greeter"; puts Greeter.greet("edge")`)
	}
	if out, err := install(); err != nil || strings.TrimSpace(out) != "Hello, edge!" {
		t.Fatal("gem install from the replica of the group", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 0 || got["unchanged"] != 2 {
		t.Fatal("a second pass changed the replica", got)
	}
	// A denial at the owner withdraws its archive from the replica.
	p.deny(team, words, teamFiles[words])
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := install(); err == nil {
		t.Fatal("installed a dependency denied at its owner from the replica", out)
	}
}
