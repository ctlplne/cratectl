// SPDX-License-Identifier: BUSL-1.1
package store

import "testing"

// A LuaRocks group owner prefix is one exact lowercase rock name, so it never
// selects a different rock that merely shares a prefix.
func TestLuaRocksOwnerPrefixesAreExactRockNames(t *testing.T) {
	for _, prefix := range []string{"words/", "lua-cjson/", "lpeg/", "a.b+c_d/", "9p/"} {
		if !ValidLuaRocksOwnerPrefix(prefix) {
			t.Error("refused", prefix)
		}
	}
	for _, prefix := range []string{"", "/", "words", "Words/", "words/x/", "-words/", "words//", "wo rds/", "words-1.0-1/x"} {
		if ValidLuaRocksOwnerPrefix(prefix) {
			t.Error("accepted", prefix)
		}
	}
	group := Repository{Mode: "group", Settings: RepositorySettings{Members: []string{"a", "b"}, NamespaceOwners: map[string]string{"words/": "b"}}}
	if got := MembersForPath(group, "words/"); len(got) != 1 || got[0] != "b" {
		t.Fatal("explicit owner", got)
	}
	if got := MembersForPath(group, "words-extra/"); len(got) != 2 {
		t.Fatal("a longer rock name inherited another rock's owner", got)
	}
}
