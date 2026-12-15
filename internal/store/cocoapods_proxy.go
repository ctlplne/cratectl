// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/podspec"
)

// CocoaPods proxies (ADR 0121) cache an upstream CDN source's indexes and
// podspecs as admitted objects, and archives that podspecs name over HTTP
// under the version's archive path.
const (
	PodIndexMedia    = "text/plain"
	podProxyIndexes  = "cocoapods-proxy/index/"
	podProxySpecs    = "cocoapods-proxy/specs/"
	MaxPodIndexBytes = 64 << 20
)

var podProxyIndex = regexp.MustCompile(`^(all_pods\.txt|all_pods_versions_[0-9a-f]_[0-9a-f]_[0-9a-f]\.txt)$`)

// PodProxyIndexPath caches one upstream index file.
func PodProxyIndexPath(file string) (string, bool) {
	return podProxyIndexes + file, podProxyIndex.MatchString(file)
}

// PodProxySpecPath caches one upstream podspec.
func PodProxySpecPath(c podspec.Coordinate) string {
	return podProxySpecs + c.Name + "/" + c.Version + ".json"
}

// ParsePodProxyPath recognizes a proxy's cached object paths: "index",
// "spec" or "archive".
func ParsePodProxyPath(p string) (podspec.Coordinate, string, string, bool) {
	if file, ok := strings.CutPrefix(p, podProxyIndexes); ok {
		return podspec.Coordinate{}, file, "index", podProxyIndex.MatchString(file)
	}
	if rest, ok := strings.CutPrefix(p, podProxySpecs); ok {
		name, version, ok := strings.Cut(strings.TrimSuffix(rest, ".json"), "/")
		c := podspec.Coordinate{Name: name, Version: version}
		return c, "", "spec", ok && strings.HasSuffix(rest, ".json") && podspec.ValidName(name) && podspec.ValidVersion(version) && PodProxySpecPath(c) == p
	}
	c, kind, ok := podspec.ParsePath(p)
	return c, "", "archive", ok && kind == "archive"
}

// ValidateCocoaPodsProxyArtifact accepts a proxy's cached object.
func ValidateCocoaPodsProxyArtifact(a Artifact) error {
	if !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	_, _, kind, ok := ParsePodProxyPath(a.Path)
	switch {
	case !ok:
		return ErrConflict
	case kind == "index" && (a.MediaType != PodIndexMedia || a.Size > MaxPodIndexBytes):
		return ErrConflict
	case kind == "spec" && (a.MediaType != PodSpecMedia || a.Size > podspec.MaxSpecBytes):
		return ErrConflict
	case kind == "archive" && (a.MediaType != PodArchiveMedia || a.Size > podspec.MaxArchiveBytes):
		return ErrConflict
	}
	return nil
}
