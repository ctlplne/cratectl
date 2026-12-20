// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// pulpNPMName is a package name as npm writes it, optionally scoped.
var pulpNPMName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)

// pulpNPMAssets lists the npm packages of a repository version at their
// canonical tarball paths, NAME/-/BASE-VERSION.tgz, where cratectl
// publishes them. Each downloads from the relative path Pulp keeps it at,
// which need not be canonical, with its artifact's SHA-256 and size
// (ADR 0225).
func pulpNPMAssets(ctx context.Context, n nexusSource, name, version string) ([]nexusAsset, error) {
	type npmPackage struct {
		Name         string `json:"name"`
		Version      string `json:"version"`
		RelativePath string `json:"relative_path"`
		Artifact     string `json:"artifact"`
		Created      string `json:"pulp_created"`
	}
	q := url.Values{"repository_version": {version}, "fields": {"name,version,relative_path,artifact,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	packages, err := pulpPages[npmPackage](ctx, n, "/pulp/api/v3/content/npm/packages/?"+q.Encode(), "npm packages of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	out := make([]nexusAsset, 0, len(packages))
	seen := map[string]bool{}
	for _, p := range packages {
		relative := p.RelativePath
		if len(p.Name) > 214 || !pulpNPMName.MatchString(p.Name) || !pulpMavenSegment(p.Version) || relative == "" || path.Clean(relative) != relative ||
			strings.HasPrefix(relative, "/") || relative == ".." || strings.HasPrefix(relative, "../") || strings.ContainsAny(relative, "\\\x00") || p.Artifact == "" {
			return nil, fmt.Errorf("source repository %s lists an npm package without a usable name, version or file", name)
		}
		canonical := p.Name + "/-/" + path.Base(p.Name) + "-" + p.Version + ".tgz"
		if seen[canonical] {
			return nil, fmt.Errorf("source repository %s lists %s %s twice", name, p.Name, p.Version)
		}
		seen[canonical] = true
		raw, _, status, err := n.get(ctx, p.Artifact, 1<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot read the artifact of %s %s in %s (HTTP %d)", p.Name, p.Version, name, status)
		}
		var artifact struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}
		if json.Unmarshal(raw, &artifact) != nil || len(artifact.SHA256) != 64 || artifact.Size < 0 {
			return nil, fmt.Errorf("the artifact of %s %s in %s has no SHA-256 and size", p.Name, p.Version, name)
		}
		out = append(out, nexusAsset{Path: canonical, Size: artifact.Size, SHA256: artifact.SHA256, Modified: p.Created, Download: relative})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}
