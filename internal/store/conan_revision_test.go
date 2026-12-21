// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/conanpkg"
)

func TestConanRevisionsRequireParentAndManifestBoundFiles(t *testing.T) {
	recipe := conanpkg.Location{Reference: conanpkg.Reference{Name: "words", Version: "1.0", User: "_", Channel: "_"}, Revision: strings.Repeat("a", 32)}
	binary := recipe
	binary.PackageID, binary.PackageRevision = strings.Repeat("b", 40), strings.Repeat("c", 32)
	metadata := "metadata/logs/build.log"
	entry := func(at conanpkg.Location, file, digest string, bound map[string]string) ConanEntry {
		at.File = file
		return ConanEntry{Location: at, Digest: digest, File: ConanFile{Validated: true, Revision: bound}}
	}
	base := []ConanEntry{
		entry(recipe, conanpkg.RecipeFile, "recipe", nil),
		entry(recipe, conanpkg.ManifestFile, "export", map[string]string{conanpkg.RecipeFile: "recipe"}),
		entry(recipe, conanpkg.SourcesArchive, "unbound", nil),
		entry(recipe, metadata, "log", nil),
		entry(binary, conanpkg.InfoFile, "info", nil),
		entry(binary, conanpkg.PackageArchive, "package", nil),
		entry(binary, conanpkg.ManifestFile, "manifest", map[string]string{conanpkg.InfoFile: "info", conanpkg.PackageArchive: "package"}),
		entry(binary, metadata, "other log", nil),
	}
	got := ConanRevisions(base)
	if len(got) != 2 || len(got[recipe]) != 3 || got[recipe][metadata].Digest != "log" ||
		got[recipe][conanpkg.SourcesArchive].Digest != "" || len(got[binary]) != 4 || got[binary][metadata].Digest != "other log" {
		t.Fatal("wrong revision membership", got)
	}
	for _, tc := range []struct {
		name       string
		index      int
		wantRecipe bool
	}{
		{"missing recipe", 0, false},
		{"missing recipe manifest", 1, false},
		{"missing package info", 4, true},
		{"missing package archive", 5, true},
		{"missing package manifest", 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			without := append(base[:tc.index:tc.index], base[tc.index+1:]...)
			revisions := ConanRevisions(without)
			if (revisions[recipe] != nil) != tc.wantRecipe || revisions[binary] != nil {
				t.Fatal("incomplete revision or its child survived")
			}
		})
	}
	base[6].File.Revision = map[string]string{conanpkg.InfoFile: "info"}
	if ConanRevisions(base)[binary] != nil {
		t.Fatal("package manifest omitted the archive binding")
	}
	base[6].File.Revision[conanpkg.PackageArchive] = "changed"
	if ConanRevisions(base)[binary] != nil {
		t.Fatal("mismatched archive digest")
	}
	base[1].File.Revision[conanpkg.SourcesArchive] = "changed"
	if len(ConanRevisions(base)) != 0 {
		t.Fatal("recipe retained a changed source archive")
	}
}

func TestConanGroupPageBounds(t *testing.T) {
	for _, paths := range [][]string{nil, make([]string, ReplicationPageLimit+1)} {
		if _, err := conanGroupPage(t.Context(), nil, "owner", false, paths); err != ErrMetadataLimit {
			t.Fatal("unbounded path list", err)
		}
	}
	if _, err := conanGroupPage(t.Context(), nil, "owner", false, []string{"conan/not-a-file"}); err != ErrNotFound {
		t.Fatal("invalid path", err)
	}
}
