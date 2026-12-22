// SPDX-License-Identifier: BUSL-1.1
package vsix

import "time"

// Asset roots carry the content digest in the path. VS Code appends an
// asset name and its own redirect query to fallbackAssetUri for a VSIX.
type Asset struct {
	Type   string `json:"assetType"`
	Source string `json:"source"`
}

type Property struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type GalleryVersion struct {
	Version    string     `json:"version"`
	Updated    time.Time  `json:"lastUpdated"`
	AssetURI   string     `json:"assetUri"`
	Fallback   string     `json:"fallbackAssetUri"`
	Files      []Asset    `json:"files"`
	Properties []Property `json:"properties"`
}

type GalleryExtension struct {
	ID          string `json:"extensionId"`
	Name        string `json:"extensionName"`
	Title       string `json:"displayName"`
	Description string `json:"shortDescription"`
	Publisher   struct {
		ID    string `json:"publisherId"`
		Name  string `json:"publisherName"`
		Title string `json:"displayName"`
	} `json:"publisher"`
	Versions   []GalleryVersion `json:"versions"`
	Statistics []struct{}       `json:"statistics"`
	Categories []string         `json:"categories"`
	Tags       []string         `json:"tags"`
	Released   time.Time        `json:"releaseDate"`
	Published  time.Time        `json:"publishedDate"`
	Updated    time.Time        `json:"lastUpdated"`
	Flags      string           `json:"flags"`
}
