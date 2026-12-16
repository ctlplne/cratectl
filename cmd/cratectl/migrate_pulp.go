// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Pulp sources (ADR 0138) list repositories and the file content of each
// repository's latest version through the Pulp 3 API and download through
// the repository's distribution in the content app.

const pulpMaxAssets = 100000

type pulpRepository struct {
	Name          string `json:"name"`
	Href          string `json:"pulp_href"`
	LatestVersion string `json:"latest_version_href"`
}

// pulpType reads a repository's plugin type ("file", "rpm", ...) from its
// href, /pulp/api/v3/repositories/PLUGIN/TYPE/ID/.
func pulpType(href string) string {
	parts := strings.Split(strings.Trim(href, "/"), "/")
	if len(parts) >= 6 && parts[3] == "repositories" {
		return parts[4]
	}
	return ""
}

func pulpRepositories(ctx context.Context, n nexusSource) ([]pulpRepository, error) {
	out := []pulpRepository{}
	next := "/pulp/api/v3/repositories/?limit=100&offset=0"
	for page := 0; next != ""; page++ {
		if page > 1000 {
			return nil, errors.New("source repository listing exceeds its page limit")
		}
		raw, _, status, err := n.get(ctx, next, 16<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list source repositories (HTTP %d)", status)
		}
		var listing struct {
			Next    *string          `json:"next"`
			Results []pulpRepository `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, errors.New("unreadable source repository list")
		}
		out = append(out, listing.Results...)
		next = ""
		if listing.Next != nil && *listing.Next != "" {
			u, err := url.Parse(*listing.Next)
			if err != nil {
				return nil, errors.New("unreadable source repository page")
			}
			next = u.RequestURI()
		}
	}
	return out, nil
}

func pulpSourceRepositories(ctx context.Context, n nexusSource) ([]nexusRepository, string, error) {
	repos, err := pulpRepositories(ctx, n)
	if err != nil {
		return nil, "", err
	}
	out := make([]nexusRepository, 0, len(repos))
	for _, r := range repos {
		out = append(out, nexusRepository{Name: r.Name, Format: pulpType(r.Href), Type: "hosted"})
	}
	server := "Pulp"
	if raw, _, status, err := n.get(ctx, "/pulp/api/v3/status/", 1<<20); err == nil && status == 200 {
		var st struct {
			Versions []struct {
				Component string `json:"component"`
				Version   string `json:"version"`
			} `json:"versions"`
		}
		if json.Unmarshal(raw, &st) == nil {
			for _, v := range st.Versions {
				if v.Component == "core" {
					server = "Pulp/" + v.Version
				}
			}
		}
	}
	return out, server, nil
}

func pulpFind(ctx context.Context, n nexusSource, name string) (pulpRepository, error) {
	repos, err := pulpRepositories(ctx, n)
	if err != nil {
		return pulpRepository{}, err
	}
	for _, r := range repos {
		if r.Name == name {
			return r, nil
		}
	}
	return pulpRepository{}, fmt.Errorf("source repository %s does not exist", name)
}

// pulpAssets lists the file content of a repository's latest version with
// each file's size from its artifact.
func pulpAssets(ctx context.Context, n nexusSource, name string) ([]nexusAsset, error) {
	repo, err := pulpFind(ctx, n, name)
	if err != nil {
		return nil, err
	}
	out := []nexusAsset{}
	if repo.LatestVersion == "" || pulpType(repo.Href) != "file" {
		return out, nil
	}
	next := "/pulp/api/v3/content/file/files/?" + url.Values{"repository_version": {repo.LatestVersion}, "limit": {"500"}, "offset": {"0"}}.Encode()
	for next != "" {
		raw, _, status, err := n.get(ctx, next, 64<<20)
		if err != nil || status != 200 {
			return nil, fmt.Errorf("cannot list content of %s (HTTP %d)", name, status)
		}
		var listing struct {
			Next    *string `json:"next"`
			Results []struct {
				RelativePath string `json:"relative_path"`
				SHA256       string `json:"sha256"`
				Artifact     string `json:"artifact"`
				Created      string `json:"pulp_created"`
			} `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, errors.New("unreadable source content listing")
		}
		for _, c := range listing.Results {
			size := int64(-1)
			if raw, _, status, err := n.get(ctx, c.Artifact, 1<<20); err == nil && status == 200 {
				var artifact struct {
					Size int64 `json:"size"`
				}
				if json.Unmarshal(raw, &artifact) == nil {
					size = artifact.Size
				}
			}
			if len(out) >= pulpMaxAssets {
				return nil, errors.New("source repository exceeds the asset limit")
			}
			out = append(out, nexusAsset{Path: strings.TrimPrefix(c.RelativePath, "/"), Size: size, SHA256: c.SHA256, Modified: c.Created})
		}
		next = ""
		if listing.Next != nil && *listing.Next != "" {
			u, err := url.Parse(*listing.Next)
			if err != nil {
				return nil, errors.New("unreadable source content page")
			}
			next = u.RequestURI()
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}

// pulpDownloadBase returns the content app URL prefix of the distribution
// serving a repository.
func pulpDownloadBase(ctx context.Context, n nexusSource, name string) (string, error) {
	repo, err := pulpFind(ctx, n, name)
	if err != nil {
		return "", err
	}
	raw, _, status, err := n.get(ctx, "/pulp/api/v3/distributions/file/file/?"+url.Values{"repository": {repo.Href}}.Encode(), 1<<20)
	if err != nil || status != 200 {
		return "", fmt.Errorf("cannot find the distribution of %s (HTTP %d)", name, status)
	}
	var listing struct {
		Results []struct {
			BasePath string `json:"base_path"`
		} `json:"results"`
	}
	if json.Unmarshal(raw, &listing) != nil || len(listing.Results) == 0 || listing.Results[0].BasePath == "" {
		return "", fmt.Errorf("source repository %s has no distribution to download from", name)
	}
	return n.base + "/pulp/content/" + strings.Trim(listing.Results[0].BasePath, "/") + "/", nil
}

// frozenSwitch records cutover and rollback for a source that cannot freeze
// repositories through its API: the operator freezes writes by hand and
// passes --source-frozen; cutover records the mapped inventory fingerprint
// and rollback reports a later change.
func frozenSwitch(ctx context.Context, n nexusSource, pairs [][2]string, state, command string, recorded map[string]string, out io.Writer) error {
	if !n.frozen {
		return fmt.Errorf("the source cannot freeze repositories through its API: freeze writes by hand, then rerun %s with --source-frozen", command)
	}
	var b strings.Builder
	changed := map[string]string{}
	for _, pair := range pairs {
		assets, err := sourceAssets(ctx, n, pair[0])
		if err != nil {
			return err
		}
		for _, a := range assets {
			fmt.Fprintf(&b, "%s\x00%s\x00%d\x00%s\n", pair[0], a.Path, a.Size, a.SHA256)
		}
		changed[pair[0]] = "frozen by operator"
	}
	fingerprint := crypt.Digest([]byte(b.String()))
	result := map[string]any{command: changed, "at": time.Now().UTC().Format(time.RFC3339), "source_inventory_sha256": fingerprint}
	if command == "cutover" {
		recorded["source_inventory_sha256"] = fingerprint
		if err := writeState(state, "cutover.json", recorded); err != nil {
			return err
		}
	} else {
		result["source_changed_since_cutover"] = recorded["source_inventory_sha256"] != fingerprint
	}
	return json.NewEncoder(out).Encode(result)
}
