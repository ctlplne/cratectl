// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"

	"ctlplne.dev/cratectl/internal/chefcb"
)

// Chef proxies (ADR 0131) cache an upstream Supermarket's universe under the
// cache policy, and cookbook archives whose metadata.json names the
// requested cookbook and version.
const (
	ChefUniversePath     = "chef-proxy/universe"
	ChefUniverseMedia    = "application/json"
	MaxChefUniverseBytes = 128 << 20
)

// ValidateChefProxyArtifact accepts a proxy's cached universe or archive.
func ValidateChefProxyArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	if a.Path == ChefUniversePath {
		if a.MediaType != ChefUniverseMedia || a.Size > MaxChefUniverseBytes {
			return ErrConflict
		}
		return nil
	}
	if _, ok := chefcb.ParseArchivePath(a.Path); !ok || a.MediaType != ChefArchiveMedia || a.Size > chefcb.MaxArchiveBytes || strings.Contains(a.Path, "..") {
		return ErrConflict
	}
	return nil
}
