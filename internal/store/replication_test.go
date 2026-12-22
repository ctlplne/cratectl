// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"
)

// A replica validates each present entry with its format's publication rules
// before fetching bytes: a Git LFS object must sit at the path its digest names.
func TestValidReplicationEntryAppliesFormatRules(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	lfs := Repository{Name: "assets", Format: GitLFSFormat, Mode: "hosted"}
	good := ReplicationEntry{Path: GitLFSObjectPath(oid), State: "present", Digest: oid, Size: 10, MediaType: GitLFSMedia, Metadata: []byte(`{}`)}
	if !ValidReplicationEntry(lfs, good) {
		t.Fatal("valid Git LFS entry refused")
	}
	for name, change := range map[string]func(*ReplicationEntry){
		"path":     func(e *ReplicationEntry) { e.Path = GitLFSObjectPath(strings.Repeat("cd", 32)) },
		"media":    func(e *ReplicationEntry) { e.MediaType = "text/plain" },
		"metadata": func(e *ReplicationEntry) { e.Metadata = []byte(`{"x":1}`) },
		"empty":    func(e *ReplicationEntry) { e.Size = 0 },
	} {
		e := good
		change(&e)
		if ValidReplicationEntry(lfs, e) {
			t.Fatal("invalid Git LFS entry accepted", name)
		}
	}
	if !ValidReplicationEntry(Repository{Format: "generic"}, ReplicationEntry{Path: "any/path", Digest: oid}) {
		t.Fatal("generic entry refused")
	}
	for _, format := range []string{"generic", "maven", GitLFSFormat, LuaRocksFormat, HelmFormat, RubyGemsFormat, AnsibleFormat, PubFormat, TerraformFormat, ConanFormat, SwiftFormat, HuggingFaceFormat, "cargo", "conda", "composer", "cran", "go", "nuget", "npm", "pypi", "oci", BazelFormat, PuppetFormat, ChefFormat, CocoaPodsFormat, RPMFormat, "apt", APKFormat, OPKGFormat, VagrantFormat, NixFormat, JetBrainsFormat, VSIXFormat, AgentPluginsFormat, SkillsFormat, HexFormat, P2Format, BowerFormat, VCSFormat} {
		if !ReplicableFormat(format) {
			t.Fatal("format not replicable", format)
		}
	}
	for _, format := range []string{"ml-repository", "agent-plugins"} {
		if ReplicableFormat(format) {
			t.Fatal("format without replication proof replicable", format)
		}
	}
}

// A RubyGems proxy replicates the archives it cached (ADR 0197): its feed
// names sha256/DIGEST/NAME/FULL_NAME.gem at gems/FULL_NAME.gem, and a
// replica's fetch of that hosted path finds the stored copy under any
// digest and name directory, never another file.
func TestRubyGemsProxyReplicatesCachedArchivesAtHostedPaths(t *testing.T) {
	if !ReplicableSource(Repository{Format: RubyGemsFormat, Mode: "proxy"}) {
		t.Fatal("a RubyGems proxy is not a replication source")
	}
	file, pattern := proxyPinnedLocator(RubyGemsFormat)
	if file != `split_part(a.path,'/',4)` || pattern != `^sha256/[0-9a-f]{64}/[^/]+/[^/]+$` {
		t.Fatal("RubyGems pinned locator", file, pattern)
	}
	if file, pattern = proxyPinnedLocator(HelmFormat); file != `split_part(a.path,'/',3)` || pattern != `^sha256/[0-9a-f]{64}/[^/]+$` {
		t.Fatal("other proxies' pinned locator changed", file, pattern)
	}
	for hosted, want := range map[string]string{"gems/words-1.0.0.gem": "words-1.0.0.gem", "gems/nokogiri-1.16.0-x86_64-linux.gem": "nokogiri-1.16.0-x86_64-linux.gem"} {
		got, ok := proxyPinnedFile(RubyGemsFormat, hosted)
		_, match, matched := proxyStoredQuery(RubyGemsFormat, hosted)
		if !ok || got != want || !matched || match != `^sha256/[0-9a-f]{64}/[^/]+/`+strings.ReplaceAll(want, ".", `\.`)+`$` {
			t.Fatal("hosted gem path", hosted, got, ok, match)
		}
	}
	for _, hosted := range []string{"gems/../x.gem", "gems/sub/x.gem", "gems/x.tar", "specs.4.8.gz", "gems/.gem", "gems/-x.gem"} {
		if _, ok := proxyPinnedFile(RubyGemsFormat, hosted); ok {
			t.Fatal("accepted", hosted)
		}
	}
}

// A Git LFS proxy keeps each object at its hosted path, so its feed lists
// those paths and a replica's fetch reads the stored object there (ADR 0197).
func TestGitLFSProxyReplicatesObjectsAtTheirPaths(t *testing.T) {
	if !ReplicableSource(Repository{Format: GitLFSFormat, Mode: "proxy"}) || proxyAtHostedPaths[GitLFSFormat] != GitLFSObjectDirectory {
		t.Fatal("a Git LFS proxy is not a replication source of its objects")
	}
	oid := strings.Repeat("ab", 32)
	query, match, ok := proxyStoredQuery(GitLFSFormat, GitLFSObjectPath(oid))
	if !ok || match != GitLFSObjectPath(oid) || !strings.Contains(query, "path=$2") {
		t.Fatal("stored object query", query, match, ok)
	}
	for _, hosted := range []string{"objects/ab/ab/" + strings.Repeat("cd", 32), "objects/" + oid, "objects/ab/ab/" + oid + "/x", "objects/ab/ab/" + strings.ToUpper(oid)} {
		if _, _, ok := proxyStoredQuery(GitLFSFormat, hosted); ok {
			t.Fatal("accepted", hosted)
		}
	}
}
