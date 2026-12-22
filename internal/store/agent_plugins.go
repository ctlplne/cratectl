// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/agentplugins"
)

const (
	AgentPluginsFormat = "agent-plugins"
	AgentPluginMedia   = "application/zip"
	agentMetadataLimit = 128 << 10
)

type AgentPluginVersion struct {
	agentplugins.Plugin
	Validated bool `json:"agent_plugin_validated"`
}

func ValidateAgentPlugin(a Artifact) (agentplugins.Plugin, error) {
	var v AgentPluginVersion
	if a.MediaType != AgentPluginMedia || a.Size < 22 || a.Size > agentplugins.UploadBytes || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > agentMetadataLimit ||
		json.Unmarshal(a.Metadata, &v) != nil || !v.Validated || !v.Valid() || a.Path != v.Path() {
		return agentplugins.Plugin{}, ErrConflict
	}
	return v.Plugin, nil
}

var agentGallery = editorGallery[agentplugins.Plugin]{
	format: AgentPluginsFormat, event: "agent.plugin.published", metadataLimit: agentMetadataLimit,
	validate: ValidateAgentPlugin, id: func(p agentplugins.Plugin) string { return p.Name },
}

func (s *Store) PublishAgentPlugin(ctx context.Context, i Identity, repo, key, fingerprint string, a Artifact) error {
	return agentGallery.publish(s, ctx, i, repo, key, fingerprint, a)
}

type AgentPluginEntry struct {
	agentplugins.Coordinate
	agentplugins.Details
	Digest string
}

// With a slug, enumerate all visible versions for a path install. A
// marketplace instead selects the latest compatible version of every slug.
func (s *Store) AgentPluginIndex(ctx context.Context, i Identity, repo Repository, harness, slug string, limit int, budget int64) ([]AgentPluginEntry, error) {
	latest := map[string]AgentPluginEntry{}
	var results []AgentPluginEntry
	err := agentGallery.visit(s, ctx, i, repo, limit, budget, func(p agentplugins.Plugin, a Artifact) {
		details, ok := p.For(harness)
		if !ok {
			return
		}
		entry := AgentPluginEntry{p.Coordinate, details, a.Digest}
		if slug != "" {
			if p.Name == slug {
				results = append(results, entry)
			}
		} else if old, found := latest[p.Name]; !found || agentplugins.Newer(p.Version, old.Version) {
			latest[p.Name] = entry
		}
	})
	if err != nil {
		return nil, err
	}
	for _, v := range latest {
		results = append(results, v)
	}
	slices.SortFunc(results, func(a, b AgentPluginEntry) int { return strings.Compare(a.Path(), b.Path()) })
	return results, nil
}

func (s *Store) AgentPluginArtifact(ctx context.Context, i Identity, repo Repository, path string) (Artifact, Repository, error) {
	c, ok := agentplugins.ParsePath(path)
	if !ok {
		return Artifact{}, Repository{}, ErrNotFound
	}
	return agentGallery.artifact(s, ctx, i, repo, path, c.Name)
}
