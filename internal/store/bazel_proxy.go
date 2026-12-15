// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"net/url"
	"path"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/bazelreg"
)

// Bazel proxies (ADR 0114) cache validated registry files under
// bazel-proxy/ followed by the registry path, and archives under
// bazel-proxy/archives/NAME/VERSION/sha256/DIGEST.
const (
	BazelProxyPrefix    = "bazel-proxy/"
	BazelProxyJSONMedia = "application/json"
	BazelProxyTextMedia = "text/plain; charset=utf-8"
	BazelProxyFileMedia = "application/octet-stream"
)

var bazelArchiveFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// BazelArchiveFileName returns the file name of an archive URL, which Bazel
// reads its archive type from.
func BazelArchiveFileName(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	name := path.Base(u.Path)
	return name, bazelArchiveFile.MatchString(name)
}

// BazelProxyArchivePath is the pinned locator of an admitted archive; it
// keeps the upstream file name so Bazel recognizes the archive type.
func BazelProxyArchivePath(c bazelreg.Coordinate, digest, file string) string {
	return "archives/" + c.Name + "/" + c.Version + "/sha256/" + digest + "/" + file
}

// ParseBazelProxyPath classifies a registry path a proxy serves: metadata,
// module, source, patch, overlay or archive, with its coordinate and, for
// patches, overlays and archives, the remaining name or digest.
func ParseBazelProxyPath(p string) (kind string, c bazelreg.Coordinate, rest string, ok bool) {
	parts := strings.SplitN(p, "/", 5)
	switch {
	case len(parts) == 3 && parts[0] == "modules" && parts[2] == "metadata.json" && bazelreg.ValidName(parts[1]):
		return "metadata", bazelreg.Coordinate{Name: parts[1]}, "", true
	case len(parts) >= 4 && parts[0] == "modules" && bazelreg.ValidName(parts[1]) && bazelreg.ValidVersion(parts[2]):
		c = bazelreg.Coordinate{Name: parts[1], Version: parts[2]}
		switch {
		case len(parts) == 4 && parts[3] == "MODULE.bazel":
			return "module", c, "", true
		case len(parts) == 4 && parts[3] == "source.json":
			return "source", c, "", true
		case len(parts) == 5 && parts[3] == "patches" && !strings.Contains(parts[4], "/") && parts[4] != "." && parts[4] != "..":
			return "patch", c, parts[4], true
		case len(parts) == 5 && parts[3] == "overlay" && bazelreg.ValidOverlayPath(parts[4]):
			return "overlay", c, parts[4], true
		}
	case len(parts) == 5 && parts[0] == "archives" && parts[3] == "sha256" && bazelreg.ValidName(parts[1]) && bazelreg.ValidVersion(parts[2]):
		digest, file, ok := strings.Cut(parts[4], "/")
		if ok && uploadDigest.MatchString(digest) && bazelArchiveFile.MatchString(file) {
			return "archive", bazelreg.Coordinate{Name: parts[1], Version: parts[2]}, digest, true
		}
	}
	return "", bazelreg.Coordinate{}, "", false
}

// ValidateBazelProxyArtifact accepts a proxy's cached registry file or
// archive.
func ValidateBazelProxyArtifact(a Artifact) error {
	p, ok := strings.CutPrefix(a.Path, BazelProxyPrefix)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	kind, _, rest, ok := ParseBazelProxyPath(p)
	switch {
	case !ok:
		return ErrConflict
	case kind == "metadata" || kind == "source":
		if a.MediaType != BazelProxyJSONMedia || a.Size > bazelreg.MaxRegistryBytes {
			return ErrConflict
		}
	case kind == "module":
		if a.MediaType != BazelProxyTextMedia || a.Size > bazelreg.MaxModuleFileBytes {
			return ErrConflict
		}
	case kind == "archive":
		if a.MediaType != BazelProxyFileMedia || a.Digest != rest || a.Size > bazelreg.MaxArchiveBytes {
			return ErrConflict
		}
	default:
		if a.MediaType != BazelProxyFileMedia || a.Size > bazelreg.MaxRegistryBytes*16 {
			return ErrConflict
		}
	}
	return nil
}
