// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// pulpMavenSegment accepts one non-empty path segment of a Maven coordinate
// or file name.
func pulpMavenSegment(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 255 && !strings.ContainsAny(s, "/\\\x00\r\n")
}

// pulpMavenAssets lists the Maven artifacts and metadata files of a
// repository's latest version at their Maven paths, GROUP/ARTIFACT/VERSION/
// FILE (metadata without a version at GROUP/ARTIFACT/FILE), where the
// repository's distribution serves them and cratectl publishes them. Each
// carries its Pulp artifact's SHA-256 and size (ADR 0223). Repository-level
// files Pulp derives under .meta/ are left out.
func pulpMavenAssets(ctx context.Context, n nexusSource, name, version string) ([]nexusAsset, error) {
	type mavenFile struct {
		GroupID    string  `json:"group_id"`
		ArtifactID string  `json:"artifact_id"`
		Version    *string `json:"version"`
		Filename   string  `json:"filename"`
		Artifact   string  `json:"artifact"`
		Created    string  `json:"pulp_created"`
	}
	q := url.Values{"repository_version": {version}, "fields": {"group_id,artifact_id,version,filename,artifact,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	var files []mavenFile
	for _, kind := range []string{"artifact", "metadata"} {
		listed, err := pulpPages[mavenFile](ctx, n, "/pulp/api/v3/content/maven/"+kind+"/?"+q.Encode(), "Maven "+kind+" files of "+name, pulpMaxAssets-len(files))
		if err != nil {
			return nil, err
		}
		files = append(files, listed...)
	}
	out := make([]nexusAsset, 0, len(files))
	seen := map[string]bool{}
	for _, f := range files {
		// Pulp derives repository-level files such as Maven's prefix file,
		// .meta/prefixes.txt; they belong to no coordinate and are not copied.
		if f.GroupID == "" && f.ArtifactID == "" && (f.Version == nil || *f.Version == "") && strings.HasPrefix(f.Filename, ".meta/") {
			continue
		}
		segments := strings.Split(f.GroupID, ".")
		usable := pulpMavenSegment(f.ArtifactID) && pulpMavenSegment(f.Filename) && f.Artifact != ""
		for _, segment := range segments {
			usable = usable && pulpMavenSegment(segment)
		}
		p := strings.Join(segments, "/") + "/" + f.ArtifactID + "/"
		if f.Version != nil && *f.Version != "" {
			usable = usable && pulpMavenSegment(*f.Version)
			p += *f.Version + "/"
		}
		p += f.Filename
		if !usable {
			v := ""
			if f.Version != nil {
				v = *f.Version
			}
			return nil, fmt.Errorf("source repository %s lists a Maven file without a usable coordinate or name: %q %q %q %q", name, f.GroupID, f.ArtifactID, v, f.Filename)
		}
		if seen[p] {
			return nil, fmt.Errorf("source repository %s lists %s twice", name, p)
		}
		seen[p] = true
		raw, _, status, err := n.get(ctx, f.Artifact, 1<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot read the artifact of %s in %s (HTTP %d)", p, name, status)
		}
		var artifact struct {
			Size   int64  `json:"size"`
			SHA256 string `json:"sha256"`
		}
		if json.Unmarshal(raw, &artifact) != nil || len(artifact.SHA256) != 64 || artifact.Size < 0 {
			return nil, fmt.Errorf("the artifact of %s in %s has no SHA-256 and size", p, name)
		}
		if len(out) >= pulpMaxAssets {
			return nil, fmt.Errorf("source repository %s exceeds the asset limit", name)
		}
		out = append(out, nexusAsset{Path: p, Size: artifact.Size, SHA256: artifact.SHA256, Modified: f.Created, Download: p})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}
