// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/debian"
	"ctlplne.dev/cratectl/internal/upstream"
)

// APT proxies (ADR 0126) cache an upstream archive's InRelease under the
// cache policy, the indexes it names under their SHA-256, and packages.
const (
	DebianUpstreamReleaseMedia = "text/plain"
	DebianIndexMedia           = "application/octet-stream"
	MaxDebianIndexBytes        = 512 << 20
)

var debianSuiteRelease = regexp.MustCompile(`^dists/[A-Za-z0-9][A-Za-z0-9._+-]{0,63}/InRelease$`)

// DebianProxyPath classifies a proxy path as "release", "index" or
// "package". For an index it also returns its Release file's path and the
// index path relative to it.
func DebianProxyPath(p string) (kind, release, relative string, ok bool) {
	if len(p) > 1024 || !upstream.SafePath(p) {
		return "", "", "", false
	}
	if p == "InRelease" || debianSuiteRelease.MatchString(p) {
		return "release", p, "", true
	}
	if strings.HasSuffix(p, ".deb") && !strings.HasPrefix(p, "dists/") {
		return "package", "", "", true
	}
	if rest, found := strings.CutPrefix(p, "dists/"); found {
		suite, rel, found := strings.Cut(rest, "/")
		if !found || !debianSuiteRelease.MatchString("dists/"+suite+"/InRelease") || rel == "" || rel == "Release" || rel == "Release.gpg" {
			return "", "", "", false
		}
		return "index", "dists/" + suite + "/InRelease", rel, true
	}
	if strings.HasPrefix(p, "pool/") || p == "Release" || p == "Release.gpg" {
		return "", "", "", false
	}
	return "index", "InRelease", p, true
}

// ValidateDebianProxyArtifact accepts a proxy's cached object.
func ValidateDebianProxyArtifact(a Artifact) error {
	kind, _, _, ok := DebianProxyPath(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	switch {
	case kind == "release" && (a.MediaType != DebianUpstreamReleaseMedia || a.Size > debian.MaxUpstreamReleaseBytes),
		kind == "index" && (a.MediaType != DebianIndexMedia || a.Size > MaxDebianIndexBytes),
		kind == "package" && (a.MediaType != DebianMedia || a.Size > debian.MaxArchiveBytes):
		return ErrConflict
	}
	return nil
}
