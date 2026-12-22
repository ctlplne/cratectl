// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"

	"ctlplne.dev/cratectl/internal/vsix"
)

const (
	VSIXCatalogPath  = VSIXFormat + "-catalog/default"
	VSIXCatalogMedia = "application/vnd.cratectl.vsix.catalog+json"
)

func decodeVSIXCatalog(a Artifact, limit int) (map[string]vsix.Entry, error) {
	var entries map[string]vsix.Entry
	if a.Path != VSIXCatalogPath || a.MediaType != VSIXCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > vsix.MaxCatalogBytes || json.Unmarshal(a.Metadata, &entries) != nil || entries == nil {
		return nil, ErrConflict
	}
	if len(entries) > min(limit, vsix.MaxCatalogEntries) {
		return nil, ErrMetadataLimit
	}
	for path, e := range entries {
		if !e.Valid() || e.Path() != path {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

var extensionMirror = editorProxy[vsix.Entry]{
	format: VSIXFormat, media: VSIXCatalogMedia, validated: "vsix_validated",
	metadataLimit: vsixMetadataLimit, catalogLimit: vsix.MaxCatalogBytes, maxEntries: vsix.MaxCatalogEntries,
	catalogName: func(path string) (string, bool) { return "default", path == VSIXCatalogPath }, decode: decodeVSIXCatalog,
	digest:     func(e vsix.Entry) string { return e.Digest },
	validEntry: func(e vsix.Entry, _, path string) bool { return e.Valid() && e.Path() == path },
	binds: func(e vsix.Entry, a Artifact) bool {
		p, err := ValidateVSIXArtifact(a)
		return err == nil && e.Binds(p)
	},
}

func (s *Store) VSIXProxyQuery(ctx context.Context, i Identity, repo Repository, plan EditorAdmission, q vsix.Query, limit int) ([]vsix.Result, int, error) {
	eligible, err := extensionMirror.index(s, ctx, i, repo, plan, limit)
	if err != nil {
		return nil, 0, err
	}
	return q.Select(ctx, eligible)
}

func (s *Store) VSIXProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan EditorAdmission) (vsix.Entry, error) {
	return extensionMirror.resolve(s, ctx, i, repo, path, plan)
}
