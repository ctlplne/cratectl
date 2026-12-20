// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
)

// pulpGalaxyName is a collection namespace or name as Galaxy allows it.
var pulpGalaxyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)

// pulpAnsibleAssets lists the collection versions and roles of a
// repository version (ADR 0226). A collection is placed at
// collections/NAMESPACE-NAME-VERSION.tar.gz, where cratectl stores a
// published one, and downloads from NAMESPACE-NAME-VERSION.tar.gz under the
// distribution; a role at roles/NAMESPACE/NAME/VERSION.tar.gz, downloading
// from NAMESPACE/NAME/VERSION.tar.gz. Each carries its Pulp artifact's
// SHA-256 and size. Collection signatures, marks and deprecations are not
// migrated, so a repository version holding any is refused rather than
// listed without them.
func pulpAnsibleAssets(ctx context.Context, n nexusSource, name, version string) ([]nexusAsset, error) {
	q := url.Values{"repository_version": {version}, "limit": {"1"}}
	for _, kind := range []string{"collection_signatures", "collection_marks", "collection_deprecations"} {
		raw, _, status, err := n.get(ctx, "/pulp/api/v3/content/ansible/"+kind+"/?"+q.Encode(), 1<<20)
		var count struct {
			Count *int `json:"count"`
		}
		if err != nil || status != 200 || json.Unmarshal(raw, &count) != nil || count.Count == nil {
			return nil, fmt.Errorf("cannot count the %s of %s (HTTP %d)", kind, name, status)
		}
		if *count.Count > 0 {
			return nil, fmt.Errorf("source repository %s holds %d %s, which this importer does not migrate", name, *count.Count, kind)
		}
	}
	type item struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Version   string `json:"version"`
		Artifact  string `json:"artifact"`
		Created   string `json:"pulp_created"`
	}
	fields := url.Values{"repository_version": {version}, "fields": {"namespace,name,version,artifact,pulp_created"}, "limit": {"500"}, "offset": {"0"}}
	out := []nexusAsset{}
	seen := map[string]bool{}
	for _, kind := range []string{"collection_versions", "roles"} {
		items, err := pulpPages[item](ctx, n, "/pulp/api/v3/content/ansible/"+kind+"/?"+fields.Encode(), "Ansible "+kind+" of "+name, pulpMaxAssets-len(out))
		if err != nil {
			return nil, err
		}
		for _, it := range items {
			var target, download string
			if kind == "roles" {
				if !pulpMavenSegment(it.Namespace) || !pulpMavenSegment(it.Name) || !pulpMavenSegment(it.Version) {
					return nil, fmt.Errorf("source repository %s lists a role without a usable namespace, name or version", name)
				}
				download = it.Namespace + "/" + it.Name + "/" + it.Version + ".tar.gz"
				target = "roles/" + download
			} else {
				if !pulpGalaxyName.MatchString(it.Namespace) || !pulpGalaxyName.MatchString(it.Name) || !pulpMavenSegment(it.Version) {
					return nil, fmt.Errorf("source repository %s lists a collection without a usable namespace, name or version", name)
				}
				download = it.Namespace + "-" + it.Name + "-" + it.Version + ".tar.gz"
				target = "collections/" + download
			}
			if seen[target] {
				return nil, fmt.Errorf("source repository %s lists %s twice", name, target)
			}
			seen[target] = true
			raw, _, status, err := n.get(ctx, it.Artifact, 1<<20)
			if err != nil || status != 200 {
				return nil, fmt.Errorf("cannot read the artifact of %s in %s (HTTP %d)", target, name, status)
			}
			var artifact struct {
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			if json.Unmarshal(raw, &artifact) != nil || len(artifact.SHA256) != 64 || artifact.Size < 0 {
				return nil, fmt.Errorf("the artifact of %s in %s has no SHA-256 and size", target, name)
			}
			out = append(out, nexusAsset{Path: target, Size: artifact.Size, SHA256: artifact.SHA256, Modified: it.Created, Download: download})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Path < out[b].Path })
	return out, nil
}
