// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBazelRecordsSealPatchesAndNameThem(t *testing.T) {
	digest := strings.Repeat("a", 64)
	integrity := "sha256-qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo="
	archive := func(change func(*BazelModule)) Artifact {
		m := BazelModule{Name: "greet", Version: "1.0.0", ModuleFile: "module(name = \"greet\", version = \"1.0.0\")\n", StripPrefix: "greet-1.0.0",
			Validated: true, Patches: map[string]string{"0001-fix.patch": integrity}, PatchStrip: 1}
		change(&m)
		raw, _ := json.Marshal(m)
		return Artifact{Path: "archives/greet/1.0.0/greet-1.0.0.tar.gz", Digest: digest, Size: 100, MediaType: BazelArchiveMedia, Metadata: raw}
	}
	if m, err := ValidateBazelArtifact(archive(func(*BazelModule) {})); err != nil || m.Patches["0001-fix.patch"] != integrity || !ValidBazelFile(archive(func(*BazelModule) {})) {
		t.Fatal("an archive sealing a patch", m, err)
	}
	if _, err := ValidateBazelArtifact(archive(func(m *BazelModule) { m.Patches, m.PatchStrip = nil, 0 })); err != nil {
		t.Fatal("an archive without patches", err)
	}
	for name, change := range map[string]func(*BazelModule){
		"strip without patches": func(m *BazelModule) { m.Patches = nil },
		"negative strip":        func(m *BazelModule) { m.PatchStrip = -1 },
		"strip beyond bound":    func(m *BazelModule) { m.PatchStrip = 17 },
		"unsafe patch name":     func(m *BazelModule) { m.Patches = map[string]string{"../fix.patch": integrity} },
		"md5 integrity":         func(m *BazelModule) { m.Patches = map[string]string{"fix.patch": "md5-AAAA"} },
		"short integrity":       func(m *BazelModule) { m.Patches = map[string]string{"fix.patch": "sha256-AAAA"} },
	} {
		if _, err := ValidateBazelArtifact(archive(change)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	patch := func(path string, change func(*BazelPatch, *Artifact)) Artifact {
		p := BazelPatch{Name: "greet", Version: "1.0.0", Patch: "0001-fix.patch", Validated: true}
		a := Artifact{Path: path, Digest: digest, Size: 64, MediaType: BazelPatchMedia}
		change(&p, &a)
		a.Metadata, _ = json.Marshal(p)
		return a
	}
	good := "modules/greet/1.0.0/patches/0001-fix.patch"
	if p, err := ValidateBazelPatchArtifact(patch(good, func(*BazelPatch, *Artifact) {})); err != nil || p.Patch != "0001-fix.patch" || !ValidBazelFile(patch(good, func(*BazelPatch, *Artifact) {})) {
		t.Fatal("a patch record", p, err)
	}
	for name, a := range map[string]Artifact{
		"other file":    patch(good, func(p *BazelPatch, _ *Artifact) { p.Patch = "0002-other.patch" }),
		"other version": patch(good, func(p *BazelPatch, _ *Artifact) { p.Version = "1.0.1" }),
		"archive media": patch(good, func(_ *BazelPatch, a *Artifact) { a.MediaType = BazelArchiveMedia }),
		"oversized":     patch(good, func(_ *BazelPatch, a *Artifact) { a.Size = 1<<20 + 1 }),
		"unvalidated":   patch(good, func(p *BazelPatch, _ *Artifact) { p.Validated = false }),
		"overlay path":  patch("modules/greet/1.0.0/overlay/0001-fix.patch", func(*BazelPatch, *Artifact) {}),
		"nested path":   patch("modules/greet/1.0.0/patches/dir/0001-fix.patch", func(*BazelPatch, *Artifact) {}),
	} {
		if _, err := ValidateBazelPatchArtifact(a); err == nil || ValidBazelFile(a) {
			t.Fatal(name, "accepted")
		}
	}
}
