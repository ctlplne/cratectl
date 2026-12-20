// SPDX-License-Identifier: BUSL-1.1
package main

import "testing"

// Source assets map to the paths cratectl publishes them at; package
// documents and index pages are derived, never copied.
func TestMigrationTargetsMapNexusLayouts(t *testing.T) {
	for _, c := range []struct {
		format, source, target string
		derived                bool
	}{
		{"npm", "words/-/words-1.2.0.tgz", "words/-/words-1.2.0.tgz", false},
		{"npm", "@acme/words/-/words-1.2.0-beta.1.tgz", "@acme/words/-/@acme/words-1.2.0-beta.1.tgz", false},
		{"npm", "words", "", true},
		{"npm", "@acme/words", "", true},
		{"npm", "words/-/other-1.0.0.tgz", "", true},
		{"pypi", "packages/migrated-words/1.0/migrated_words-1.0-py3-none-any.whl", "migrated_words-1.0-py3-none-any.whl", false},
		{"pypi", "packages/migrated-words/1.0/migrated-words-1.0.tar.gz", "migrated-words-1.0.tar.gz", false},
		{"pypi", "simple/migrated-words/", "", true},
		{"pypi", "packages/migrated-words/1.0/notes.txt", "", true},
		{"raw", "docs/readme.txt", "docs/readme.txt", false},
		{"python", "packages/cratectl-words/1.0/cratectl_words-1.0-py3-none-any.whl", "cratectl_words-1.0-py3-none-any.whl", false},
		{"rpm", "Packages/c/cratectl-base-1.0-1.noarch.rpm", "Packages/c/cratectl-base-1.0-1.noarch.rpm", false},
		{"rpm", "Packages/x/cratectl-base-1.0-1.noarch.rpm", "", false},
		{"rpm", "cratectl-base-1.0-1.noarch.rpm", "", false},
		{"rpm", "repodata/repomd.xml", "", true},
		{"maven2", "com/acme/lib/1.0/lib-1.0.jar", "com/acme/lib/1.0/lib-1.0.jar", false},
		// cratectl computes Maven checksums, so checksum files are derived.
		{"maven2", "com/acme/lib/1.0/lib-1.0.jar.sha1", "", true},
		{"maven", "com/acme/lib/maven-metadata.xml", "com/acme/lib/maven-metadata.xml", false},
		{"maven", "com/acme/lib/maven-metadata.xml.md5", "", true},
		{"maven", "com/acme/lib/maven-metadata.xml.sha256", "", true},
		{"maven", "com/acme/lib/1.0/lib-1.0.pom.sha512", "", true},
		{"raw", "docs/readme.txt.sha1", "docs/readme.txt.sha1", false},
	} {
		target, derived := migrationTarget(c.format, c.source)
		if target != c.target || derived != c.derived {
			t.Errorf("%s %s: got %q derived=%v, want %q derived=%v", c.format, c.source, target, derived, c.target, c.derived)
		}
	}
}

// A Pulp RPM publication serves each package where its layout puts it.
func TestPulpRPMLayouts(t *testing.T) {
	const sum = "dd5557c0e31b08ad9c637218a488c13ab2ac6736358787198cb672f39dfcc57e"
	for _, c := range []struct{ layout, want string }{
		{"", "Packages/c/Cratectl-base-1.0-1.noarch.rpm"},
		{"nested_alphabetically", "Packages/c/Cratectl-base-1.0-1.noarch.rpm"},
		{"flat", "Packages/Cratectl-base-1.0-1.noarch.rpm"},
		{"nested_by_digest", "Packages/c/by-digest/dd5557-Cratectl-base-1.0-1.noarch.rpm"},
	} {
		if got, err := pulpRPMPath(c.layout, "Cratectl-base-1.0-1.noarch.rpm", sum); err != nil || got != c.want {
			t.Errorf("%q: got %q %v, want %q", c.layout, got, err, c.want)
		}
	}
	if _, err := pulpRPMPath("nested_by_digest", "a.rpm", ""); err == nil {
		t.Error("a digest layout without the digest was accepted")
	}
	if _, err := pulpRPMPath("by_vendor", "a.rpm", sum); err == nil {
		t.Error("an unknown layout was accepted")
	}
	for href, want := range map[string]string{
		"/pulp/api/v3/repositories/rpm/rpm/01a2/":          "rpm",
		"/pulp/api/v3/repositories/python/python/01a2/":    "python",
		"/pulp/api/v3/repositories/file/file/01a2/":        "file",
		"/pulp/api/v3/repositories/container/container/1/": "container",
		"/pulp/api/v3/remotes/rpm/rpm/01a2/":               "",
	} {
		if got := pulpType(href); got != want {
			t.Errorf("%s: got %q, want %q", href, got, want)
		}
	}
}
