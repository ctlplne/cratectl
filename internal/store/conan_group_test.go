// SPDX-License-Identifier: BUSL-1.1
package store

import "testing"

// A Conan group listing is confined to one recipe name, and so read only
// from that name's owner, exactly when its prefix names one.
func TestConanPrefixNameConfinesListingsToOneRecipe(t *testing.T) {
	for prefix, want := range map[string]struct {
		name string
		ok   bool
	}{
		"conan/":                   {"", true},
		"conan/words/":             {"words", true},
		"conan/words/1.0/_/_/":     {"words", true},
		"conan/words/1.0/_/_/abc/": {"words", true},
		"conan/words":              {"", false},
		"conan//":                  {"", false},
		"gems/words/":              {"", false},
		"":                         {"", false},
	} {
		name, ok := conanPrefixName(prefix)
		if name != want.name || ok != want.ok {
			t.Errorf("conanPrefixName(%q) = %q, %v; want %q, %v", prefix, name, ok, want.name, want.ok)
		}
	}
	if ConanGroupKey("words") != "words/" {
		t.Fatal("namespace owner key")
	}
}
