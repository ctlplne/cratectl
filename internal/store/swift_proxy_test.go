// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"testing"

	"ctlplne.dev/cratectl/internal/swiftpkg"
)

// A Swift proxy catalog path names one canonical package and round-trips;
// anything else is not a catalog.
func TestSwiftProxyCatalogPathsRoundTrip(t *testing.T) {
	id, _ := swiftpkg.ParseIdentity("Example", "Word_Kit")
	p := SwiftProxyCatalogPath(id)
	if p != "swift-catalog/example/word_kit" {
		t.Fatal(p)
	}
	if parsed, ok := ParseSwiftProxyCatalogPath(p); !ok || parsed.Key() != id.Key() {
		t.Fatal("parse", parsed, ok)
	}
	for _, bad := range []string{"swift-catalog/Example/word_kit", "swift-catalog/example", "swift-catalog/example/word_kit/1.0.0",
		"swift-catalog/example.words", "packages/example/words/1.0.0.zip", "swift-catalog/-x/y"} {
		if _, ok := ParseSwiftProxyCatalogPath(bad); ok {
			t.Error("accepted", bad)
		}
	}
}

// A stored catalog holds unique strict versions within the limit and has
// the catalog media type.
func TestDecodeSwiftProxyCatalogChecksVersions(t *testing.T) {
	decode := func(versions []string, media string) error {
		data, err := json.Marshal(SwiftProxyCatalog{Versions: versions})
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeSwiftProxyCatalog(Artifact{Path: "swift-catalog/example/words", MediaType: media, Metadata: data}, 2)
		return err
	}
	if err := decode([]string{"1.1.0", "1.0.0-rc.1"}, SwiftProxyCatalogMedia); err != nil {
		t.Fatal(err)
	}
	if err := decode(nil, SwiftProxyCatalogMedia); err != nil {
		t.Fatal("empty catalog", err)
	}
	for label, versions := range map[string][]string{"leading v": {"v1.0.0"}, "duplicate": {"1.0.0", "1.0.0"},
		"over the limit": {"1.0.0", "1.0.1", "1.0.2"}, "partial": {"1.0"}} {
		if decode(versions, SwiftProxyCatalogMedia) == nil {
			t.Error("accepted", label)
		}
	}
	if decode([]string{"1.0.0"}, "application/json") == nil {
		t.Fatal("accepted another media type")
	}
}
