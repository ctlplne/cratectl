// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

// A stored LuaRocks proxy catalog must name valid, unique rock versions
// within the limit, at the one catalog path with its own media type.
func TestDecodeLuaRocksProxyCatalogChecksRocks(t *testing.T) {
	decode := func(path, media string, rocks map[string][]string) error {
		data, err := json.Marshal(LuaRocksProxyCatalog{Rocks: rocks})
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeLuaRocksProxyCatalog(Artifact{Path: path, MediaType: media, Metadata: data}, 3)
		return err
	}
	good := map[string][]string{"words": {"1.0-1", "2.0-1"}, "lua-cjson": {"2.1.0-1"}}
	if err := decode(LuaRocksProxyCatalogPath, LuaRocksProxyCatalogMedia, good); err != nil {
		t.Fatal(err)
	}
	if err := decode(LuaRocksProxyCatalogPath, LuaRocksProxyCatalogMedia, nil); err != nil {
		t.Fatal("an empty catalog", err)
	}
	if decode("luarocks-catalog/other", LuaRocksProxyCatalogMedia, good) == nil || decode(LuaRocksProxyCatalogPath, SwiftProxyCatalogMedia, good) == nil {
		t.Fatal("catalog accepted at another path or media type")
	}
	for label, rocks := range map[string]map[string][]string{
		"invalid name":      {"Words": {"1.0-1"}},
		"invalid version":   {"words": {"1.0"}},
		"duplicate version": {"words": {"1.0-1", "1.0-1"}},
		"over the limit":    {"a": {"1.0-1", "2.0-1"}, "b": {"1.0-1", "2.0-1"}},
	} {
		if decode(LuaRocksProxyCatalogPath, LuaRocksProxyCatalogMedia, rocks) == nil {
			t.Error("accepted", label)
		}
	}
}

// Only a source rock may name the rockspec digest it carries.
func TestLuaRockRockspecBindingIsForSourceRocks(t *testing.T) {
	digest := strings.Repeat("a", 64)
	artifact := func(path, media string, rock LuaRock) Artifact {
		data, err := json.Marshal(rock)
		if err != nil {
			t.Fatal(err)
		}
		return Artifact{Path: path, MediaType: media, Size: 10, Digest: digest, Metadata: data}
	}
	src := LuaRock{Package: "words", Version: "1.0-1", Arch: "src", Validated: true, Rockspec: digest}
	if _, err := ValidateLuaRockArtifact(artifact("words-1.0-1.src.rock", LuaSourceRockMedia, src)); err != nil {
		t.Fatal(err)
	}
	src.Rockspec = "not a digest"
	if _, err := ValidateLuaRockArtifact(artifact("words-1.0-1.src.rock", LuaSourceRockMedia, src)); err == nil {
		t.Fatal("malformed rockspec binding accepted")
	}
	spec := LuaRock{Package: "words", Version: "1.0-1", Arch: "rockspec", Validated: true, Rockspec: digest}
	if _, err := ValidateLuaRockArtifact(artifact("words-1.0-1.rockspec", LuaRockspecMedia, spec)); err == nil {
		t.Fatal("a rockspec bound to a rockspec")
	}
}
