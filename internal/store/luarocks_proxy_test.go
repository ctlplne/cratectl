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

func TestLuaRockSignatureRecordsNameTheFileTheySign(t *testing.T) {
	file, signs := strings.Repeat("a", 64), strings.Repeat("b", 64)
	record := func(change func(*LuaRockSignature, *Artifact)) Artifact {
		sig := LuaRockSignature{Package: "words", Version: "1.0-1", Arch: "src", Signs: signs, KeyID: "0123456789ABCDEF", Validated: true}
		a := Artifact{Path: "words-1.0-1.src.rock.asc", Digest: file, Size: 228, MediaType: LuaRockSignatureMedia}
		change(&sig, &a)
		a.Metadata, _ = json.Marshal(sig)
		return a
	}
	if sig, err := ValidateLuaRockSignatureArtifact(record(func(*LuaRockSignature, *Artifact) {})); err != nil || sig.Signs != signs || !ValidLuaRocksFile(record(func(*LuaRockSignature, *Artifact) {})) {
		t.Fatal("a rock's signature record", sig, err)
	}
	unsigned := record(func(s *LuaRockSignature, a *Artifact) {
		s.KeyID, s.Arch, a.Path = "", "rockspec", "words-1.0-1.rockspec.asc"
	})
	if _, err := ValidateLuaRockSignatureArtifact(unsigned); err != nil {
		t.Fatal("a rockspec's signature naming no key", err)
	}
	for name, change := range map[string]func(*LuaRockSignature, *Artifact){
		"no suffix":        func(_ *LuaRockSignature, a *Artifact) { a.Path = "words-1.0-1.src.rock" },
		"not a rock":       func(_ *LuaRockSignature, a *Artifact) { a.Path = "manifest.asc" },
		"other package":    func(s *LuaRockSignature, _ *Artifact) { s.Package = "greeter" },
		"other version":    func(s *LuaRockSignature, _ *Artifact) { s.Version = "1.0-2" },
		"other arch":       func(s *LuaRockSignature, _ *Artifact) { s.Arch = "all" },
		"rock media":       func(_ *LuaRockSignature, a *Artifact) { a.MediaType = LuaSourceRockMedia },
		"oversized":        func(_ *LuaRockSignature, a *Artifact) { a.Size = 16<<10 + 1 },
		"empty":            func(_ *LuaRockSignature, a *Artifact) { a.Size = 0 },
		"bad digest":       func(_ *LuaRockSignature, a *Artifact) { a.Digest = "sha256:" + file },
		"signs nothing":    func(s *LuaRockSignature, _ *Artifact) { s.Signs = "" },
		"lowercase key ID": func(s *LuaRockSignature, _ *Artifact) { s.KeyID = "0123456789abcdef" },
		"short key ID":     func(s *LuaRockSignature, _ *Artifact) { s.KeyID = "89ABCDEF" },
		"unvalidated":      func(s *LuaRockSignature, _ *Artifact) { s.Validated = false },
		"double suffix":    func(_ *LuaRockSignature, a *Artifact) { a.Path = "words-1.0-1.src.rock.asc.asc" },
		"rock as a signature": func(s *LuaRockSignature, a *Artifact) {
			a.Path, a.MediaType = "words-1.0-1.src.rock", LuaSourceRockMedia
		},
		"signature of a group": func(s *LuaRockSignature, a *Artifact) { a.Path = "words/1.0-1.src.rock.asc" },
	} {
		a := record(change)
		if _, err := ValidateLuaRockSignatureArtifact(a); err == nil {
			t.Fatal(name, "accepted", a)
		}
		if strings.HasSuffix(a.Path, LuaRockSignatureSuffix) && ValidLuaRocksFile(a) {
			t.Fatal(name, "is a LuaRocks file", a)
		}
	}
}
