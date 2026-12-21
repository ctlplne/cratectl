// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"cmp"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
)

// Asset roots carry the content digest in the path. VS Code appends an
// asset name and its own redirect query to fallbackAssetUri for a VSIX.
type extensionAsset struct {
	Type   string `json:"assetType"`
	Source string `json:"source"`
}

type extensionProperty struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type galleryVersion struct {
	Version    string              `json:"version"`
	Updated    time.Time           `json:"lastUpdated"`
	AssetURI   string              `json:"assetUri"`
	Fallback   string              `json:"fallbackAssetUri"`
	Files      []extensionAsset    `json:"files"`
	Properties []extensionProperty `json:"properties"`
}

type galleryExtension struct {
	ID          string `json:"extensionId"`
	Name        string `json:"extensionName"`
	Title       string `json:"displayName"`
	Description string `json:"shortDescription"`
	Publisher   struct {
		ID    string `json:"publisherId"`
		Name  string `json:"publisherName"`
		Title string `json:"displayName"`
	} `json:"publisher"`
	Versions   []galleryVersion `json:"versions"`
	Statistics []struct{}       `json:"statistics"`
	Categories []string         `json:"categories"`
	Tags       []string         `json:"tags"`
	Released   time.Time        `json:"releaseDate"`
	Published  time.Time        `json:"publishedDate"`
	Updated    time.Time        `json:"lastUpdated"`
	Flags      string           `json:"flags"`
}

func encodeVSIXResults(public, repo string, rows []vsix.Result, total int, limit int64, latest bool) ([]byte, error) {
	base := public + "/vscode/" + repo + "/assets/"
	var extensions []galleryExtension
	remaining := limit
	for _, row := range rows {
		first := row.Versions[0]
		ext := galleryExtension{ID: vsix.GalleryID("extension", first.ID), Name: first.Name, Title: cmp.Or(first.DisplayName, first.Name), Description: first.Description,
			Categories: first.Categories, Tags: first.Tags, Released: row.Published.UTC(), Published: row.Published.UTC(), Updated: row.Updated.UTC()}
		ext.Publisher.Name, ext.Publisher.Title = first.Publisher, first.Publisher
		ext.Publisher.ID = vsix.GalleryID("publisher", first.Publisher)
		for _, release := range row.Versions {
			root := base + release.ID + "/" + release.Version + "/" + release.Digest
			// Bound expansion before allocating four copies of each asset root.
			remaining -= int64(4*len(root) + len(release.Engine) + len(release.Version))
			if remaining < 0 {
				return nil, store.ErrMetadataLimit
			}
			props := []extensionProperty{{vsix.EngineProperty, release.Engine}, {vsix.DependenciesProperty, strings.Join(release.Dependencies, ",")}, {vsix.PackProperty, strings.Join(release.Pack, ",")}}
			if release.PreRelease {
				props = append(props, extensionProperty{vsix.PreReleaseProperty, "true"})
			}
			ext.Versions = append(ext.Versions, galleryVersion{Version: release.Version, Updated: release.Created.UTC(), AssetURI: root, Fallback: root, Properties: props,
				Files: []extensionAsset{{vsix.ArchiveAsset, root + "/" + vsix.ArchiveAsset}, {vsix.ManifestAsset, root + "/" + vsix.ManifestAsset}}})
		}
		extensions = append(extensions, ext)
	}
	counts := []any{map[string]any{"metadataType": "ResultCount", "metadataItems": []any{map[string]any{"name": "TotalCount", "count": total}}}}
	var body any = map[string]any{"results": []any{map[string]any{"extensions": extensions, "resultMetadata": counts}}}
	if latest {
		if len(extensions) != 1 {
			return nil, store.ErrNotFound
		}
		body = extensions[0]
	}
	data, err := json.Marshal(body)
	if err == nil && int64(len(data)) > limit {
		return nil, store.ErrMetadataLimit
	}
	return data, err
}

func (s *Server) vsixQuery(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	latest := path != vsix.QueryPath
	if !latest && r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "method_not_allowed", "Query the extension gallery with POST.")
		return
	}
	endpoint, err := url.Parse(s.PublicURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		fail(w, 503, "gallery_url_required", "Configure the public HTTPS gallery URL for extension assets.")
		return
	}
	var q vsix.Query
	if latest {
		parts := strings.Split(strings.TrimPrefix(path, vsix.GalleryPath), "/")
		if (r.Method != "GET" && r.Method != "HEAD") || len(parts) != 3 || parts[2] != "latest" {
			respondErr(w, store.ErrNotFound)
			return
		}
		q, err = vsix.LatestQuery(parts[0] + "." + parts[1])
	} else {
		raw, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, vsix.MaxQueryBytes))
		if readErr != nil {
			fail(w, 400, "invalid_gallery_query", "Provide a bounded gallery query.")
			return
		}
		q, err = vsix.ParseQuery(raw)
	}
	if err != nil || r.URL.RawQuery != "" {
		fail(w, 400, "invalid_gallery_query", "Supply one supported extension filter and a page size of at most 200.")
		return
	}
	rows, total, err := s.DB.VSIXQuery(r.Context(), i, repo, q, s.NativeVersionLimit, s.NativeMetadataBytes)
	if err != nil {
		respondErr(w, err)
		return
	}
	data, err := encodeVSIXResults(s.PublicURL, repo.Name, rows, total, s.NativeMetadataBytes, latest)
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != "HEAD" {
		w.Write(data)
	}
}
