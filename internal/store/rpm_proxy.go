// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/rpm"
	"ctlplne.dev/cratectl/internal/upstream"
)

// RPM proxies (ADR 0124) cache an upstream repository's repomd.xml under
// the cache policy, the data files it names under their checksums, and
// packages under their upstream locations.
const (
	RPMRepomdMedia  = "text/xml"
	RPMDataMedia    = "application/octet-stream"
	MaxRPMDataBytes = 512 << 20
)

var rpmDataName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// RPMProxyKind classifies a proxy path: "repomd", "data" or "package".
func RPMProxyKind(p string) (string, bool) {
	if p == "repodata/repomd.xml" {
		return "repomd", true
	}
	if name, ok := strings.CutPrefix(p, "repodata/"); ok {
		return "data", rpmDataName.MatchString(name)
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	return "package", upstream.SafePath(p) && strings.HasSuffix(base, ".rpm") && len(p) <= 1024
}

// ValidateRPMProxyArtifact accepts a proxy's cached object.
func ValidateRPMProxyArtifact(a Artifact) error {
	kind, ok := RPMProxyKind(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	switch {
	case kind == "repomd" && (a.MediaType != RPMRepomdMedia || a.Size > rpm.MaxRepomdBytes),
		kind == "data" && (a.MediaType != RPMDataMedia || a.Size > MaxRPMDataBytes),
		kind == "package" && (a.MediaType != RPMMedia || a.Size > rpm.MaxPackageBytes):
		return ErrConflict
	}
	return nil
}
