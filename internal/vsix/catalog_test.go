// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"
)

const galleryRoot = "https://registry.example/vscode/owned/"

func listing(n int) GalleryExtension {
	name := fmt.Sprintf("test-%04d", n)
	id := "team." + name
	g := GalleryExtension{ID: GalleryID("extension", id), Name: name, Title: "Current release"}
	g.Publisher.Name, g.Publisher.ID = "team", GalleryID("publisher", "team")
	for _, version := range []string{"2.0.0", "1.0.1"} {
		root := galleryRoot + "assets/" + id + "/" + version + "/" + strings.Repeat("a", 64)
		g.Versions = append(g.Versions, GalleryVersion{Version: version, AssetURI: root, Fallback: root, Updated: time.Unix(1700000000, 0).UTC(),
			Files:      []Asset{{ArchiveAsset, root + "/" + ArchiveAsset}, {ManifestAsset, root + "/" + ManifestAsset}},
			Properties: []Property{{EngineProperty, "^1.80.0"}, {DependenciesProperty, "team.dep"}}})
	}
	return g
}

func galleryPage(t *testing.T, total int, groups ...GalleryExtension) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"results": []any{map[string]any{"extensions": groups, "resultMetadata": []any{map[string]any{"metadataType": "ResultCount", "metadataItems": []any{map[string]any{"name": "TotalCount", "count": total}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProxyCatalogRequiresCompleteOrderedPages(t *testing.T) {
	var cat Catalog
	if query, err := ParseQuery(cat.Query()); err != nil || query.page != 1 || query.size != pageSize {
		t.Fatal("catalog query", err)
	}
	first := make([]GalleryExtension, pageSize)
	for i := range first {
		first[i] = listing(i)
	}
	total := pageSize + 1
	done, err := cat.Add(t.Context(), galleryRoot, galleryPage(t, total, first...), 2*total)
	if err != nil || done {
		t.Fatal("first page", done, err)
	}
	if query, err := ParseQuery(cat.Query()); err != nil || query.page != 2 {
		t.Fatal("next page", err)
	}
	for _, bad := range [][]byte{galleryPage(t, total, listing(0)), galleryPage(t, total+1, listing(pageSize)), galleryPage(t, total)} {
		if _, err := cat.Add(t.Context(), galleryRoot, bad, 2*total); err == nil {
			t.Fatal("accepted inconsistent page")
		}
	}
	done, err = cat.Add(t.Context(), galleryRoot, galleryPage(t, total, listing(pageSize)), 2*total)
	if err != nil || !done || len(cat.Entries) != 2*total {
		t.Fatal("last page", done, err)
	}
	current := cat.Entries["extensions/team.test-0000/2.0.0.vsix"]
	previous := cat.Entries["extensions/team.test-0000/1.0.1.vsix"]
	if !current.Valid() || !previous.Valid() || previous.DisplayName != "" || current.DisplayName != "Current release" || galleryRoot+current.ArchivePath() != first[0].Versions[0].Files[0].Source {
		t.Fatal("release binding")
	}
	p := current.Extension
	if !current.Binds(p) {
		t.Fatal("matching descriptor rejected")
	}
	p.Dependencies = nil
	if current.Binds(p) {
		t.Fatal("dependency mismatch")
	}
}

func TestProxyCatalogRejectsUnboundAssets(t *testing.T) {
	for name, mutate := range map[string]func(*GalleryExtension){
		"publisher":       func(g *GalleryExtension) { g.Publisher.Name = "elsewhere" },
		"asset authority": func(g *GalleryExtension) { g.Versions[0].Files[1].Source = "https://other.example/manifest" },
		"fallback":        func(g *GalleryExtension) { g.Versions[0].Fallback += "?redirect=true" },
		"digest": func(g *GalleryExtension) {
			v := &g.Versions[0]
			v.AssetURI += "1"
			v.Fallback = v.AssetURI
			for i := range v.Files {
				v.Files[i].Source = v.AssetURI + "/" + v.Files[i].Type
			}
		},
		"duplicate file":     func(g *GalleryExtension) { g.Versions[0].Files[0] = g.Versions[0].Files[1] },
		"duplicate property": func(g *GalleryExtension) { g.Versions[0].Properties[1] = g.Versions[0].Properties[0] },
		"duplicate release":  func(g *GalleryExtension) { g.Versions[1] = g.Versions[0] },
		"inverted versions":  func(g *GalleryExtension) { g.Versions[1], g.Versions[0] = g.Versions[0], g.Versions[1] },
		"missing engine":     func(g *GalleryExtension) { g.Versions[0].Properties = nil },
	} {
		t.Run(name, func(t *testing.T) {
			var cat Catalog
			g := listing(1)
			mutate(&g)
			if _, err := cat.Add(t.Context(), galleryRoot, galleryPage(t, 1, g), 2); err == nil {
				t.Fatal("bad catalog")
			}
		})
	}
	var c Catalog
	b := galleryPage(t, 1, listing(0))
	if _, err := c.Add(t.Context(), galleryRoot, b, 1); err == nil {
		t.Fatal("exceeded version budget")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if boundedPage(ctx, b) || boundedPage(t.Context(), bytes.Repeat([]byte(" "), MaxCatalogBytes+1)) || boundedPage(t.Context(), []byte("["+strings.Repeat("null,", MaxCatalogEntries)+"null]")) {
		t.Fatal("page budget")
	}
}
