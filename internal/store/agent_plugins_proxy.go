// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"strings"

	"ctlplne.dev/cratectl/internal/agentplugins"
)

const AgentPluginCatalogMedia = "application/vnd.cratectl.agent-plugins.catalog+json"

// AgentPluginCatalogs lists the marketplace documents a proxy may fetch, in
// the order a request that names no harness consults them.
var AgentPluginCatalogs = []string{"default", "claude", "codex", "cursor", "vscode"}

func AgentPluginCatalogPath(harness string) string {
	if harness == "" {
		harness = "default"
	}
	return AgentPluginsFormat + "-catalog/" + harness
}

func AgentPluginCatalogName(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, AgentPluginsFormat+"-catalog/")
	return name, ok && (name == "default" || name != "" && agentplugins.ValidHarness(name))
}

func catalogHarness(name string) string {
	if name == "default" {
		return ""
	}
	return name
}

func decodeAgentPluginCatalog(a Artifact, limit int) (map[string]agentplugins.Remote, error) {
	name, ok := AgentPluginCatalogName(a.Path)
	var entries map[string]agentplugins.Remote
	if !ok || a.MediaType != AgentPluginCatalogMedia || !uploadDigest.MatchString(a.Digest) || len(a.Metadata) > agentplugins.MaxCatalogBytes ||
		json.Unmarshal(a.Metadata, &entries) != nil || entries == nil {
		return nil, ErrConflict
	}
	if len(entries) > min(limit, agentplugins.MaxCatalogEntries) {
		return nil, ErrMetadataLimit
	}
	for path, e := range entries {
		if !e.Valid() || path != e.Path() || e.Harness != catalogHarness(name) {
			return nil, ErrConflict
		}
	}
	return entries, nil
}

var agentMirror = editorProxy[agentplugins.Remote]{
	format: AgentPluginsFormat, media: AgentPluginCatalogMedia, validated: "agent_plugin_validated",
	metadataLimit: agentMetadataLimit, catalogLimit: agentplugins.MaxCatalogBytes, maxEntries: agentplugins.MaxCatalogEntries,
	catalogName: AgentPluginCatalogName, decode: decodeAgentPluginCatalog,
	digest: func(e agentplugins.Remote) string { return e.Digest },
	validEntry: func(e agentplugins.Remote, name, path string) bool {
		return e.Valid() && e.Path() == path && e.Harness == catalogHarness(name)
	},
	binds: func(e agentplugins.Remote, a Artifact) bool {
		p, err := ValidateAgentPlugin(a)
		return err == nil && e.Binds(p)
	},
}

// AgentPluginProxyIndex lists the releases one remote marketplace offers
// that local policy lets a reader download.
func (s *Store) AgentPluginProxyIndex(ctx context.Context, i Identity, repo Repository, plan EditorAdmission, limit int) ([]AgentPluginEntry, error) {
	entries, err := agentMirror.index(s, ctx, i, repo, plan, limit)
	if err != nil {
		return nil, err
	}
	out := make([]AgentPluginEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, AgentPluginEntry{e.Coordinate, e.Details, e.Digest})
	}
	return out, nil
}

func (s *Store) AgentPluginProxyBinding(ctx context.Context, i Identity, repo Repository, path string, plan EditorAdmission) (agentplugins.Remote, error) {
	return agentMirror.resolve(s, ctx, i, repo, path, plan)
}
