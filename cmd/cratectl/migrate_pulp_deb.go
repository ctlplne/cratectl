// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"ctlplne.dev/cratectl/internal/debian"
)

// pulpDebAssets lists the Debian packages of a repository's latest version.
// Each is published in cratectl at its pool path, named by the package,
// version and architecture of its control stanza, and downloaded from where
// the distribution's publication serves it: under pool/all/ for a simple
// publication, under its release component's pool for a structured one
// (ADR 0222). The publication must be of the latest version.
func pulpDebAssets(ctx context.Context, n nexusSource, name string, repo pulpRepository) ([]nexusAsset, error) {
	served, err := pulpServing(ctx, n, repo)
	if err != nil {
		return nil, err
	}
	target := served.publication
	if target == "" {
		// A distribution of the repository serves its latest publication.
		target = "/pulp/api/v3/publications/deb/apt/?" + url.Values{"repository": {repo.Href}, "ordering": {"-pulp_created"}, "limit": {"1"}}.Encode()
	}
	raw, _, status, err := n.get(ctx, target, 1<<20)
	if err != nil || status != 200 {
		return nil, fmt.Errorf("cannot read the publication of %s (HTTP %d)", name, status)
	}
	type debPublication struct {
		Version    string `json:"repository_version"`
		Simple     bool   `json:"simple"`
		Structured bool   `json:"structured"`
	}
	var publication debPublication
	if served.publication != "" {
		if json.Unmarshal(raw, &publication) != nil {
			return nil, fmt.Errorf("unreadable publication of %s", name)
		}
	} else {
		var listing struct {
			Results []debPublication `json:"results"`
		}
		if json.Unmarshal(raw, &listing) != nil {
			return nil, fmt.Errorf("unreadable publications of %s", name)
		}
		if len(listing.Results) == 0 {
			return nil, fmt.Errorf("source repository %s has no publication to download from", name)
		}
		publication = listing.Results[0]
	}
	if publication.Version != repo.LatestVersion {
		return nil, fmt.Errorf("the distribution of %s serves %s, not its latest version %s: publish and distribute the latest version first", name, publication.Version, repo.LatestVersion)
	}
	if !publication.Simple && !publication.Structured {
		return nil, fmt.Errorf("the publication of %s is neither simple nor structured", name)
	}
	version := url.Values{"repository_version": {repo.LatestVersion}, "limit": {"500"}, "offset": {"0"}}
	// A structured publication serves each package under the pool of its
	// release component; the first by name when it has several.
	components := map[string]string{}
	if !publication.Simple {
		type releaseComponent struct {
			Href  string `json:"pulp_href"`
			Plain string `json:"plain_component"`
		}
		releases, err := pulpPages[releaseComponent](ctx, n, "/pulp/api/v3/content/deb/release_components/?"+version.Encode(), "release components of "+name, pulpMaxAssets)
		if err != nil {
			return nil, err
		}
		plain := map[string]string{}
		for _, r := range releases {
			if r.Plain == "" || strings.ContainsAny(r.Plain, "/\\\x00") || r.Plain == "." || r.Plain == ".." {
				return nil, fmt.Errorf("source repository %s has a release component without a usable name", name)
			}
			plain[r.Href] = r.Plain
		}
		type packageComponent struct {
			Package   string `json:"package"`
			Component string `json:"release_component"`
		}
		memberships, err := pulpPages[packageComponent](ctx, n, "/pulp/api/v3/content/deb/package_release_components/?"+version.Encode(), "package components of "+name, pulpMaxAssets*4)
		if err != nil {
			return nil, err
		}
		for _, m := range memberships {
			if c, ok := plain[m.Component]; ok && (components[m.Package] == "" || c < components[m.Package]) {
				components[m.Package] = c
			}
		}
	}
	type debPackage struct {
		Href         string `json:"pulp_href"`
		Package      string `json:"package"`
		Version      string `json:"version"`
		Architecture string `json:"architecture"`
		RelativePath string `json:"relative_path"`
		SHA256       string `json:"sha256"`
		Artifact     string `json:"artifact"`
		Created      string `json:"pulp_created"`
	}
	fields := url.Values{"repository_version": {repo.LatestVersion}, "fields": {"pulp_href,package,version,architecture,relative_path,sha256,artifact,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	packages, err := pulpPages[debPackage](ctx, n, "/pulp/api/v3/content/deb/packages/?"+fields.Encode(), "Debian packages of "+name, pulpMaxAssets)
	if err != nil {
		return nil, err
	}
	out := make([]nexusAsset, 0, len(packages))
	seen := map[string]bool{}
	for _, p := range packages {
		pool := "pool/" + p.Package + "/" + p.Version + "/" + p.Architecture + "/" + p.Package + ".deb"
		file, ok := strings.CutPrefix(p.RelativePath, "pool/")
		if !debian.ValidPoolPath(pool) || !ok || file == "" || path.Clean(file) != file || strings.HasPrefix(file, "../") || strings.ContainsAny(file, "\\\x00") {
			return nil, fmt.Errorf("source repository %s lists a package without a usable name, version, architecture or file", name)
		}
		if seen[pool] {
			return nil, fmt.Errorf("source repository %s lists %s %s for %s twice", name, p.Package, p.Version, p.Architecture)
		}
		seen[pool] = true
		component := "all"
		if !publication.Simple {
			if component = components[p.Href]; component == "" {
				return nil, fmt.Errorf("the publication of %s serves %s %s in no release component", name, p.Package, p.Version)
			}
		}
		size := int64(-1)
		if raw, _, status, err := n.get(ctx, p.Artifact, 1<<20); err == nil && status == 200 {
			var artifact struct {
				Size int64 `json:"size"`
			}
			if json.Unmarshal(raw, &artifact) == nil {
				size = artifact.Size
			}
		}
		out = append(out, nexusAsset{Path: pool, Size: size, SHA256: p.SHA256, Modified: p.Created, Download: "pool/" + component + "/" + file})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}
