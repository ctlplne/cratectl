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
	for _, format := range []string{"generic", "maven", GitLFSFormat, LuaRocksFormat, HelmFormat, RubyGemsFormat, AnsibleFormat, PubFormat, TerraformFormat, ConanFormat, SwiftFormat, HuggingFaceFormat, "cargo", "conda", "composer", "cran", "go", "nuget", "npm", "pypi", "oci", BazelFormat, PuppetFormat, ChefFormat, CocoaPodsFormat, RPMFormat, "apt", APKFormat, OPKGFormat, VagrantFormat, NixFormat, SkillsFormat, HexFormat, P2Format, BowerFormat, VCSFormat} {
		if !ReplicableFormat(format) {
			t.Fatal("format not replicable", format)
		}
	}
	for _, format := range []string{"jetbrains", "agent-plugins"} {
		if ReplicableFormat(format) {
			t.Fatal("format without replication proof replicable", format)
		}
	}
}
