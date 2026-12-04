// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
)

// Each Conan proxy catalog path names exactly one listing and round-trips;
// anything else is not a catalog.
func TestConanProxyCatalogPathsRoundTrip(t *testing.T) {
	ref, _ := conanpkg.ParseReference("words", "1.0", "_", "_")
	rrev, prev := strings.Repeat("a", 32), strings.Repeat("b", 32)
	pkg := strings.Repeat("c", 40)
	for _, c := range []struct {
		at   conanpkg.Location
		path string
		kind ConanProxyCatalogKind
	}{
		{conanpkg.Location{Reference: ref}, "conan-catalog/words/1.0/_/_/revisions", ConanRecipeRevisions},
		{conanpkg.Location{Reference: ref, Revision: rrev}, "conan-catalog/words/1.0/_/_/" + rrev + "/files", ConanRecipeFiles},
		{conanpkg.Location{Reference: ref, Revision: rrev, PackageID: pkg}, "conan-catalog/words/1.0/_/_/" + rrev + "/packages/" + pkg + "/revisions", ConanPackageRevisions},
		{conanpkg.Location{Reference: ref, Revision: rrev, PackageID: pkg, PackageRevision: prev}, "conan-catalog/words/1.0/_/_/" + rrev + "/packages/" + pkg + "/" + prev + "/files", ConanPackageFiles},
	} {
		if got := ConanProxyCatalogPath(c.at); got != c.path {
			t.Fatalf("path %q, want %q", got, c.path)
		}
		at, kind, ok := ParseConanProxyCatalogPath(c.path)
		if !ok || kind != c.kind || at != c.at {
			t.Fatalf("parse %q = %v %v %v", c.path, at, kind, ok)
		}
	}
	for _, p := range []string{
		"conan-catalog/words/1.0/_/_/latest",
		"conan-catalog/words/1.0/_/_/" + rrev + "/files/conanfile.py",
		"conan-catalog/words/1.0/_/_/xyz/files",
		"conan-catalog/words/1.0/_/_/" + rrev + "/packages/" + pkg + "/files",
		"conan-catalog/Words!/1.0/_/_/revisions",
		"conan/words/1.0/_/_/revisions",
	} {
		if _, _, ok := ParseConanProxyCatalogPath(p); ok {
			t.Fatal("accepted", p)
		}
	}
}

// A stored catalog must match its path's kind: canonical unique revisions
// with times, or a sorted list of the files that kind of revision may hold,
// including the manifest.
func TestDecodeConanProxyCatalogChecksKindAndEntries(t *testing.T) {
	ref, _ := conanpkg.ParseReference("words", "1.0", "_", "_")
	rrev := strings.Repeat("a", 32)
	revisions := ConanProxyCatalogPath(conanpkg.Location{Reference: ref})
	files := ConanProxyCatalogPath(conanpkg.Location{Reference: ref, Revision: rrev})
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	encode := func(c ConanProxyCatalog) []byte {
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	decode := func(path string, c ConanProxyCatalog) error {
		_, err := DecodeConanProxyCatalog(Artifact{Path: path, MediaType: ConanProxyCatalogMedia, Metadata: encode(c)}, 2)
		return err
	}
	if err := decode(revisions, ConanProxyCatalog{Revisions: []ConanProxyRevision{{ID: rrev, Time: now}}}); err != nil {
		t.Fatal("valid revisions", err)
	}
	if err := decode(files, ConanProxyCatalog{Files: []string{conanpkg.RecipeFile, conanpkg.ManifestFile}}); err != nil {
		t.Fatal("valid files", err)
	}
	for label, bad := range map[string]struct {
		path string
		c    ConanProxyCatalog
	}{
		"duplicate revision":       {revisions, ConanProxyCatalog{Revisions: []ConanProxyRevision{{ID: rrev, Time: now}, {ID: rrev, Time: now}}}},
		"invalid revision":         {revisions, ConanProxyCatalog{Revisions: []ConanProxyRevision{{ID: "nothex", Time: now}}}},
		"revision without time":    {revisions, ConanProxyCatalog{Revisions: []ConanProxyRevision{{ID: rrev}}}},
		"over the limit":           {revisions, ConanProxyCatalog{Revisions: []ConanProxyRevision{{ID: rrev, Time: now}, {ID: strings.Repeat("b", 32), Time: now}, {ID: strings.Repeat("c", 32), Time: now}}}},
		"files in a revision list": {revisions, ConanProxyCatalog{Files: []string{conanpkg.ManifestFile}}},
		"no manifest":              {files, ConanProxyCatalog{Files: []string{conanpkg.RecipeFile}}},
		"package file in a recipe": {files, ConanProxyCatalog{Files: []string{conanpkg.InfoFile, conanpkg.ManifestFile}}},
		"unsorted files":           {files, ConanProxyCatalog{Files: []string{conanpkg.ManifestFile, conanpkg.RecipeFile}}},
		"duplicate file":           {files, ConanProxyCatalog{Files: []string{conanpkg.ManifestFile, conanpkg.ManifestFile}}},
	} {
		if decode(bad.path, bad.c) == nil {
			t.Error("accepted", label)
		}
	}
	if _, err := DecodeConanProxyCatalog(Artifact{Path: files, MediaType: ConanMedia(conanpkg.RecipeFile), Metadata: encode(ConanProxyCatalog{Files: []string{conanpkg.ManifestFile}})}, 2); err == nil {
		t.Fatal("accepted a catalog with another media type")
	}
}
