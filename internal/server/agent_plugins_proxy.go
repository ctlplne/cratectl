// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/store"
)

// agentPluginArchive resolves one release. A proxy consults its remote
// marketplaces in order, because a harness's own marketplace may list an
// older compatible release than the unified one. A marketplace the origin
// does not publish lists nothing; any other failure stops the search.
func (s *Server) agentPluginArchive(ctx context.Context, i store.Identity, repo store.Repository, path, pin string, force bool) (resolvedArtifact, error) {
	if repo.Mode != "proxy" {
		a, source, err := s.DB.AgentPluginArtifact(ctx, i, repo, path)
		return resolvedArtifact{artifact: a, source: source, selectedAtSnapshot: true}, err
	}
	for _, name := range store.AgentPluginCatalogs {
		resolved, err := s.editorProxyArchive(ctx, i, repo, path, pin, store.AgentPluginCatalogPath(name), force)
		if !errors.Is(err, store.ErrNotFound) {
			return resolved, err
		}
	}
	return resolvedArtifact{}, store.ErrNotFound
}

func (s *Server) agentPluginRemoteIndex(ctx context.Context, i store.Identity, repo store.Repository, harness string, force bool) ([]store.AgentPluginEntry, error) {
	plan, _, err := s.editorProxyCatalog(ctx, i, repo, store.AgentPluginCatalogPath(harness), force)
	if err != nil {
		return nil, err
	}
	return s.DB.AgentPluginProxyIndex(ctx, i, repo, plan, s.NativeVersionLimit)
}

// agentPluginVersions lists the visible releases of one plugin.
func (s *Server) agentPluginVersions(ctx context.Context, i store.Identity, repo store.Repository, name string) ([]store.AgentPluginEntry, error) {
	if repo.Mode != "proxy" {
		return s.DB.AgentPluginIndex(ctx, i, repo, "", name, s.NativeVersionLimit, s.NativeMetadataBytes)
	}
	var out []store.AgentPluginEntry
	for _, catalog := range store.AgentPluginCatalogs {
		if catalog == "default" {
			catalog = ""
		}
		entries, err := s.agentPluginRemoteIndex(ctx, i, repo, catalog, false)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Name == name && !slices.ContainsFunc(out, func(known store.AgentPluginEntry) bool { return known.Version == e.Version }) {
				out = append(out, e)
			}
		}
	}
	slices.SortFunc(out, func(a, b store.AgentPluginEntry) int { return strings.Compare(a.Version, b.Version) })
	return out, nil
}

// agentPluginVisible reports whether a reader may download the release. A
// proxy answers from its marketplaces without transferring the archive.
func (s *Server) agentPluginVisible(ctx context.Context, i store.Identity, repo store.Repository, c agentplugins.Coordinate) error {
	if repo.Mode != "proxy" {
		_, _, err := s.DB.AgentPluginArtifact(ctx, i, repo, c.Path())
		return err
	}
	entries, err := s.agentPluginVersions(ctx, i, repo, c.Name)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(entries, func(e store.AgentPluginEntry) bool { return e.Coordinate == c }) {
		return store.ErrNotFound
	}
	return nil
}

func (s *Server) stageAgentPluginCatalog(ctx context.Context, i store.Identity, base, path string, body io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(agentplugins.MaxCatalogBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	harness, _ := store.AgentPluginCatalogName(path)
	if harness == "default" {
		harness = ""
	}
	entries, err := agentplugins.ParseCatalog(ctx, raw, base, harness, s.NativeVersionLimit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	metadata, err := json.Marshal(entries, json.Deterministic(true))
	if err != nil || int64(len(metadata)) > limit {
		return "upstream_metadata_budget"
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &obj, store.AgentPluginCatalogMedia, metadata
	return ""
}
