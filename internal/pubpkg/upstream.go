// SPDX-License-Identifier: BUSL-1.1
package pubpkg

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
	"strings"
)

// MaxListingBytes bounds one upstream package listing, and MaxListingVersions
// the versions it may carry.
const (
	MaxListingBytes    = 16 << 20
	MaxListingVersions = 10000
)

var sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// UpstreamVersion is one version of an upstream repository's package listing
// (GET /api/packages/NAME): its pubspec as JSON, the archive URL and the
// archive's SHA-256 the listing advertises.
type UpstreamVersion struct {
	Version    string
	Pubspec    []byte
	ArchiveURL string
	SHA256     string
	Published  string
	Retracted  bool
}

// ParseListing decodes one upstream listing for name. A version is kept only
// when it is canonical, unique, carries a lowercase archive SHA-256 and an
// absolute archive URL, and its pubspec declares the same name and version.
// Other versions are skipped, so they are never advertised.
func ParseListing(data []byte, name string, limit int) ([]UpstreamVersion, error) {
	if !ValidName(name) || len(data) == 0 || len(data) > MaxListingBytes || limit < 1 {
		return nil, ErrPackage
	}
	var listing struct {
		Name     string `json:"name"`
		Versions []struct {
			Version   string         `json:"version"`
			Pubspec   jsontext.Value `json:"pubspec"`
			URL       string         `json:"archive_url"`
			SHA256    string         `json:"archive_sha256"`
			Published string         `json:"published"`
			Retracted bool           `json:"retracted"`
		} `json:"versions"`
	}
	if json.Unmarshal(data, &listing) != nil || listing.Name != name || len(listing.Versions) > min(limit, MaxListingVersions) {
		return nil, ErrPackage
	}
	seen := map[string]bool{}
	out := make([]UpstreamVersion, 0, len(listing.Versions))
	for _, v := range listing.Versions {
		if !ValidVersion(v.Version) || seen[v.Version] || !sha256Pattern.MatchString(v.SHA256) || len(v.Published) > 64 ||
			len(v.URL) > 2048 || !(strings.HasPrefix(v.URL, "https://") || strings.HasPrefix(v.URL, "http://")) {
			continue
		}
		spec, err := ParsePubspecJSON(v.Pubspec)
		if err != nil || spec.Name != name || spec.Version != v.Version {
			continue
		}
		seen[v.Version] = true
		out = append(out, UpstreamVersion{Version: v.Version, Pubspec: []byte(v.Pubspec), ArchiveURL: v.URL, SHA256: v.SHA256,
			Published: v.Published, Retracted: v.Retracted})
	}
	return out, nil
}

// PinnedPath locates a proxied archive by the digest its listing advertised:
// sha256/DIGEST/NAME-VERSION.tar.gz. Names cannot contain '-', so the first
// one separates the name from the version.
func PinnedPath(name, version, digest string) string {
	return "sha256/" + digest + "/" + name + "-" + version + ".tar.gz"
}

// ParsePinnedPath reverses PinnedPath for a canonical locator.
func ParsePinnedPath(p string) (name, version, digest string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 3 || parts[0] != "sha256" || !sha256Pattern.MatchString(parts[1]) || !strings.HasSuffix(parts[2], ".tar.gz") {
		return "", "", "", false
	}
	name, version, found := strings.Cut(strings.TrimSuffix(parts[2], ".tar.gz"), "-")
	if !found || !ValidName(name) || !ValidVersion(version) {
		return "", "", "", false
	}
	return name, version, parts[1], true
}
