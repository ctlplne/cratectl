// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"strings"

	"ctlplne.dev/cratectl/internal/jetbrains"
	"github.com/jackc/pgx/v5"
)

const JetBrainsCatalogMedia = "application/vnd.cratectl.jetbrains.catalog+json"

// Each product/build query has its own validators and generation. Only
// canonical build numbers and the default feed can address catalog rows.
func JetBrainsCatalogPath(build string) string {
	if build == "" {
		build = "default"
	}
	return JetBrainsFormat + "-catalog/" + build
}

func JetBrainsCatalogName(path string) (string, bool) {
	key, ok := strings.CutPrefix(path, JetBrainsFormat+"-catalog/")
	if !ok {
		return "", false
	}
	_, valid := jetbrains.Build(key)
	return key, key == "default" || valid
}

func decodeJetBrainsCatalog(a Artifact, limit int) (map[string]jetbrains.Remote, error) {
	key, ok := JetBrainsCatalogName(a.Path)
	var entries map[string]jetbrains.Remote
	if !ok || a.MediaType != JetBrainsCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > jetbrains.MaxCatalogBytes ||
		json.Unmarshal(a.Metadata, &entries) != nil || len(entries) == 0 {
		return nil, ErrConflict
	}
	if len(entries) > min(limit, jetbrains.MaxCatalogEntries) {
		return nil, ErrMetadataLimit
	}
	build, _ := jetbrains.Build(key)
	ids := map[string]bool{}
	for path, e := range entries {
		if !e.Valid() || path != e.Path() || ids[e.ID] || key != "default" && !e.Supports(build) {
			return nil, ErrConflict
		}
		ids[e.ID] = true
	}
	return entries, nil
}

var pluginMirror = editorProxy[jetbrains.Remote]{
	format: JetBrainsFormat, media: JetBrainsCatalogMedia, validated: "jetbrains_validated", alternatePackaging: true,
	metadataLimit: jetBrainsMetadataLimit, catalogLimit: jetbrains.MaxCatalogBytes, maxEntries: jetbrains.MaxCatalogEntries,
	catalogName: JetBrainsCatalogName, decode: decodeJetBrainsCatalog, digest: func(e jetbrains.Remote) string { return e.Digest },
	validEntry: func(e jetbrains.Remote, key, path string) bool {
		build, _ := jetbrains.Build(key)
		return e.Valid() && e.Path() == path && (key == "default" || e.Supports(build))
	},
	binds: func(e jetbrains.Remote, a Artifact) bool {
		p, err := ValidateJetBrainsArtifact(a)
		return err == nil && e.Binds(p)
	},
	checkTarget: func(ctx context.Context, tx pgx.Tx, repo string, e jetbrains.Remote) error {
		return jetBrainsTarget(ctx, tx, repo, e.Coordinate)
	},
}

func (s *Store) JetBrainsProxyIndex(ctx context.Context, i Identity, repo Repository, plan EditorAdmission, limit int) ([]JetBrainsEntry, error) {
	entries, err := pluginMirror.index(s, ctx, i, repo, plan, limit)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, ErrNotFound
	}
	out := make([]JetBrainsEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, JetBrainsEntry{Plugin: e.Plugin, Digest: e.Digest})
	}
	return out, nil
}

func (s *Store) JetBrainsProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan EditorAdmission) (jetbrains.Remote, error) {
	return pluginMirror.resolve(s, ctx, i, repo, path, plan)
}
