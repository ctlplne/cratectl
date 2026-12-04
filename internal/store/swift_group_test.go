// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/swiftpkg"
)

// A Swift group owner prefix is a canonical lowercase scope or package key,
// so it matches the stored archive keys exactly.
func TestSwiftOwnerPrefixesAreCanonicalScopesOrPackages(t *testing.T) {
	id, _ := swiftpkg.ParseIdentity("Example", "Word_Kit")
	if key := SwiftGroupKey(id); key != "example/word_kit/" || !ValidSwiftOwnerPrefix(key) {
		t.Fatal(key)
	}
	for _, prefix := range []string{"example/", "a-b/", "example/word_kit/", "x/y-z/"} {
		if !ValidSwiftOwnerPrefix(prefix) {
			t.Error("refused", prefix)
		}
	}
	for _, prefix := range []string{"", "/", "example", "Example/", "example/Words/", "example.words/", "example/words/x/",
		"-example/", "example/_words/", "example//", "example/words/../"} {
		if ValidSwiftOwnerPrefix(prefix) {
			t.Error("accepted", prefix)
		}
	}
}
