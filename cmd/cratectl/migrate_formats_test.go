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
		{"maven2", "com/acme/lib/1.0/lib-1.0.jar", "com/acme/lib/1.0/lib-1.0.jar", false},
	} {
		target, derived := migrationTarget(c.format, c.source)
		if target != c.target || derived != c.derived {
			t.Errorf("%s %s: got %q derived=%v, want %q derived=%v", c.format, c.source, target, derived, c.target, c.derived)
		}
	}
}
