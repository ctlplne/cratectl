// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"
)

const (
	MaxSourceBytes   = 64 << 10
	MaxPatches       = 64
	MaxOverlayFiles  = 256
	MaxPatchStrip    = 16
	MaxRegistryBytes = 1 << 20
)

var patchName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// Source is a registry source.json for an archive. Only archive sources with
// SHA-256 integrity are accepted; mirror URLs are not carried.
type Source struct {
	Type        string            `json:"type,omitempty"`
	URL         string            `json:"url"`
	Integrity   string            `json:"integrity"`
	StripPrefix string            `json:"strip_prefix,omitempty"`
	Patches     map[string]string `json:"patches,omitempty"`
	PatchStrip  int               `json:"patch_strip,omitempty"`
	Overlay     map[string]string `json:"overlay,omitempty"`
}

// IntegrityDigest returns the hexadecimal SHA-256 of a "sha256-BASE64"
// subresource integrity value.
func IntegrityDigest(value string) (string, bool) {
	encoded, ok := strings.CutPrefix(value, "sha256-")
	if !ok {
		return "", false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return hex.EncodeToString(raw), true
}

// Integrity is the "sha256-BASE64" value of a hexadecimal SHA-256.
func Integrity(digest string) (string, bool) {
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	return "sha256-" + base64.StdEncoding.EncodeToString(raw), true
}

// ValidOverlayPath accepts a clean relative path inside the source tree.
func ValidOverlayPath(p string) bool {
	return p != "" && len(p) <= 256 && path.Clean(p) == p && !strings.HasPrefix(p, "/") && p != "." && p != ".." &&
		!strings.HasPrefix(p, "../") && !strings.ContainsAny(p, "\\\x00\r\n")
}

// ParseSource reads and bounds a registry source.json.
func ParseSource(data []byte) (Source, error) {
	var s Source
	if len(data) > MaxSourceBytes || json.Unmarshal(data, &s) != nil {
		return Source{}, ErrModule
	}
	u, err := url.Parse(s.URL)
	if s.Type != "" && s.Type != "archive" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(s.URL) > 2048 ||
		len(s.StripPrefix) > 256 || s.StripPrefix != "" && !ValidOverlayPath(s.StripPrefix) || s.PatchStrip < 0 || s.PatchStrip > MaxPatchStrip ||
		len(s.Patches) > MaxPatches || len(s.Overlay) > MaxOverlayFiles {
		return Source{}, ErrModule
	}
	if _, ok := IntegrityDigest(s.Integrity); !ok {
		return Source{}, ErrModule
	}
	for name, integrity := range s.Patches {
		if _, ok := IntegrityDigest(integrity); !ok || !patchName.MatchString(name) || name == "." || name == ".." {
			return Source{}, ErrModule
		}
	}
	for file, integrity := range s.Overlay {
		if _, ok := IntegrityDigest(integrity); !ok || !ValidOverlayPath(file) {
			return Source{}, ErrModule
		}
	}
	return s, nil
}

// ParseMetadata reads a registry metadata.json and keeps its valid versions
// and yanked versions.
func ParseMetadata(data []byte) ([]string, map[string]string, error) {
	var m struct {
		Versions []string          `json:"versions"`
		Yanked   map[string]string `json:"yanked_versions"`
	}
	if len(data) > MaxRegistryBytes || json.Unmarshal(data, &m) != nil || len(m.Versions) > 10000 {
		return nil, nil, ErrModule
	}
	versions := []string{}
	seen := map[string]bool{}
	for _, v := range m.Versions {
		if ValidVersion(v) && !seen[v] {
			seen[v] = true
			versions = append(versions, v)
		}
	}
	yanked := map[string]string{}
	for v, reason := range m.Yanked {
		if seen[v] && len(reason) <= 1024 {
			yanked[v] = reason
		}
	}
	return versions, yanked, nil
}
