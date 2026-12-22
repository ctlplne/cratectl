// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

const (
	MaxCatalogBytes   = 4 << 20
	MaxCatalogEntries = 10000
	pageSize          = 200
)

// Collect one complete, ordered catalog across bounded upstream pages. A
// caller's own search, filters, paging and credentials never reach the source.
type Catalog struct {
	Entries           map[string]Entry
	page, total, seen int
	last              string
}

func (c *Catalog) Query() []byte {
	return []byte(fmt.Sprintf(`{"filters":[{"criteria":[{"filterType":8,"value":"Microsoft.VisualStudio.Code"}],"pageNumber":%d,"pageSize":%d,"sortBy":0,"sortOrder":0}],"assetTypes":[],"flags":147}`, c.page+1, pageSize))
}

// Check nesting, counts and cancellation before allocating a typed
// slice for each JSON array. A byte budget alone admits many empty rows.
func boundedPage(ctx context.Context, data []byte) bool {
	if len(data) > MaxCatalogBytes {
		return false
	}
	d := jsontext.NewDecoder(bytes.NewReader(data))
	for n := 0; n < 1<<19; n++ {
		if n%256 == 0 && ctx.Err() != nil {
			return false
		}
		depth := d.StackDepth()
		if depth > 12 {
			return false
		}
		if depth > 0 {
			_, used := d.StackIndex(depth)
			if used > MaxCatalogEntries {
				return false
			}
		}
		if _, err := d.ReadToken(); err != nil {
			return err == io.EOF
		}
	}
	return false
}

func (c *Catalog) Add(ctx context.Context, base string, data []byte, limit int) (bool, error) {
	var response struct {
		Results []struct {
			Extensions *[]GalleryExtension `json:"extensions"`
			Metadata   []struct {
				Type  string `json:"metadataType"`
				Items []struct {
					Name  string `json:"name"`
					Count *int   `json:"count"`
				} `json:"metadataItems"`
			} `json:"resultMetadata"`
		} `json:"results"`
	}
	if limit < 1 || !boundedPage(ctx, data) || !strings.HasPrefix(base, "https://") || !strings.HasSuffix(base, "/") || json.Unmarshal(data, &response, json.RejectUnknownMembers(true)) != nil || len(response.Results) != 1 {
		return false, ErrQuery
	}
	r := response.Results[0]
	if r.Extensions == nil || len(r.Metadata) != 1 || r.Metadata[0].Type != "ResultCount" || len(r.Metadata[0].Items) != 1 {
		return false, ErrQuery
	}
	item := r.Metadata[0].Items[0]
	if item.Name != "TotalCount" || item.Count == nil || *item.Count < 0 || *item.Count > min(MaxCatalogEntries, limit) {
		return false, ErrQuery
	}
	if c.page == 0 {
		c.total = *item.Count
		c.Entries = make(map[string]Entry)
	}
	if c.total != *item.Count || len(*r.Extensions) != min(pageSize, c.total-c.seen) {
		return false, ErrQuery
	}
	for _, group := range *r.Extensions {
		id := strings.ToLower(group.Publisher.Name + "." + group.Name)
		if !ValidID(id) || id <= c.last || group.ID != GalleryID("extension", id) || group.Publisher.ID != GalleryID("publisher", group.Publisher.Name) || len(group.Versions) == 0 || len(group.Versions) > min(limit, MaxCatalogEntries)-len(c.Entries) {
			return false, ErrQuery
		}
		for k, v := range group.Versions {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			e := Entry{Extension: Extension{Coordinate: Coordinate{ID: id, Version: v.Version}, Publisher: group.Publisher.Name, Name: group.Name}, Created: v.Updated}
			// A gallery returns a single title, description and search terms for
			// the latest release. Never apply them to older visible releases.
			if k == 0 {
				e.DisplayName, e.Description, e.Categories, e.Tags = group.Title, group.Description, group.Categories, group.Tags
			}
			if !e.bindVersion(v, base) || c.Entries[e.Path()].Digest != "" || k > 0 && semver.Compare("v"+group.Versions[k-1].Version, "v"+v.Version) <= 0 {
				return false, ErrQuery
			}
			c.Entries[e.Path()] = e
		}
		c.last = id
		c.seen++
	}
	c.page++
	return c.seen == c.total, nil
}

func (e Entry) Valid() bool {
	return e.Extension.Valid() && !e.Created.IsZero() && len(e.Digest) == 64 && strings.Trim(e.Digest, "0123456789abcdef") == ""
}

func (e Entry) ArchivePath() string {
	return "assets/" + e.ID + "/" + e.Version + "/" + e.Digest + "/" + ArchiveAsset
}

func (e Entry) Binds(p Extension) bool {
	return e.Coordinate == p.Coordinate && e.Publisher == p.Publisher && e.Name == p.Name && e.Engine == p.Engine && e.PreRelease == p.PreRelease && slices.Equal(e.Dependencies, p.Dependencies) && slices.Equal(e.Pack, p.Pack)
}

func (e *Entry) bindVersion(v GalleryVersion, base string) bool {
	// Rebuild the only permitted URL from the configured directory, the
	// coordinate and the pin. No upstream URL is stored or followed.
	root := base + "assets/" + e.ID + "/" + e.Version + "/"
	if !strings.HasPrefix(v.AssetURI, root) || v.AssetURI != v.Fallback || len(v.Files) != 2 || len(v.Properties) > 4 {
		return false
	}
	e.Digest = strings.TrimPrefix(v.AssetURI, root)
	files := map[string]bool{ManifestAsset: true, ArchiveAsset: true}
	for _, f := range v.Files {
		if !files[f.Type] || f.Source != v.AssetURI+"/"+f.Type {
			return false
		}
		delete(files, f.Type)
	}
	seen := map[string]bool{}
	for _, p := range v.Properties {
		if seen[p.Key] || len(p.Value) > 64*202 {
			return false
		}
		seen[p.Key] = true
		switch p.Key {
		case EngineProperty:
			e.Engine = p.Value
		case DependenciesProperty:
			if p.Value != "" {
				e.Dependencies = strings.Split(p.Value, ",")
			}
		case PackProperty:
			if p.Value != "" {
				e.Pack = strings.Split(p.Value, ",")
			}
		case PreReleaseProperty:
			if p.Value != "true" {
				return false
			}
			e.PreRelease = true
		default:
			return false
		}
	}
	return e.Valid()
}
