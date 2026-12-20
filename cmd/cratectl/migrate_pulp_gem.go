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

// pulpServedPublication reads the publication a repository's distribution
// serves, or its latest publication when the distribution serves the
// repository, into out, and returns the repository version it publishes.
// It refuses a publication of an older version than the latest, whose
// new content the distribution would not serve.
func pulpServedPublication(ctx context.Context, n nexusSource, name string, repo pulpRepository, endpoint string, out any) error {
	served, err := pulpServing(ctx, n, repo)
	if err != nil {
		return err
	}
	var raw []byte
	var status int
	if served.publication != "" {
		raw, _, status, err = n.get(ctx, served.publication, 1<<20)
	} else {
		raw, _, status, err = n.get(ctx, "/pulp/api/v3/publications/"+endpoint+"/?"+url.Values{"repository": {repo.Href}, "ordering": {"-pulp_created"}, "limit": {"1"}}.Encode(), 1<<20)
		if err == nil && status == 200 {
			var listing struct {
				Results []json.RawMessage `json:"results"`
			}
			if json.Unmarshal(raw, &listing) != nil {
				return fmt.Errorf("unreadable publications of %s", name)
			}
			if len(listing.Results) == 0 {
				return fmt.Errorf("source repository %s has no publication to download from", name)
			}
			raw = listing.Results[0]
		}
	}
	if err != nil || status != 200 {
		return fmt.Errorf("cannot read the publication of %s (HTTP %d)", name, status)
	}
	var version struct {
		Version string `json:"repository_version"`
	}
	if json.Unmarshal(raw, &version) != nil || json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("unreadable publication of %s", name)
	}
	if version.Version != repo.LatestVersion {
		return fmt.Errorf("the distribution of %s serves %s, not its latest version %s: publish and distribute the latest version first", name, version.Version, repo.LatestVersion)
	}
	return nil
}

// pulpGemAssets lists the gems of a repository's latest version at
// gems/FILE.gem, where the distribution's publication serves them and
// cratectl stores a pushed gem, each with its SHA-256 and its artifact's
// size (ADR 0224).
func pulpGemAssets(ctx context.Context, n nexusSource, name string, repo pulpRepository) ([]nexusAsset, error) {
	var publication struct{}
	if err := pulpServedPublication(ctx, n, name, repo, "gem/gem", &publication); err != nil {
		return nil, err
	}
	type gem struct {
		Checksum  string            `json:"checksum"`
		Artifacts map[string]string `json:"artifacts"`
		Created   string            `json:"pulp_created"`
	}
	q := url.Values{"repository_version": {repo.LatestVersion}, "fields": {"checksum,artifacts,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	gems, err := pulpPages[gem](ctx, n, "/pulp/api/v3/content/gem/gem/?"+q.Encode(), "gems of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	out := make([]nexusAsset, 0, len(gems))
	seen := map[string]bool{}
	for _, g := range gems {
		file, href := "", ""
		for p, h := range g.Artifacts {
			if strings.HasPrefix(p, "gems/") && strings.HasSuffix(p, ".gem") {
				if file != "" {
					return nil, fmt.Errorf("source repository %s lists a gem with two gem files", name)
				}
				file, href = p, h
			}
		}
		base := strings.TrimPrefix(file, "gems/")
		if file == "" || base == ".gem" || strings.ContainsAny(base, "/\\\x00") || strings.HasPrefix(base, ".") || len(g.Checksum) != 64 {
			return nil, fmt.Errorf("source repository %s lists a gem without a usable gem file or SHA-256", name)
		}
		if seen[file] {
			return nil, fmt.Errorf("source repository %s lists %s twice", name, file)
		}
		seen[file] = true
		size := int64(-1)
		if raw, _, status, err := n.get(ctx, href, 1<<20); err == nil && status == 200 {
			var artifact struct {
				Size int64 `json:"size"`
			}
			if json.Unmarshal(raw, &artifact) == nil {
				size = artifact.Size
			}
		}
		out = append(out, nexusAsset{Path: file, Size: size, SHA256: g.Checksum, Modified: g.Created, Download: file})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}
