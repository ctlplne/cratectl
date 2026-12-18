// SPDX-License-Identifier: BUSL-1.1
package galaxy

import (
	"encoding/json/v2"
	"maps"
	"strings"
	"unicode/utf8"
)

// MaxPageBytes bounds one upstream versions page or version detail, and
// MaxListingVersions the versions one collection may list.
const (
	MaxPageBytes       = 4 << 20
	MaxListingVersions = 10000
	PageSize           = 100
)

// VersionsPage is one page of GET v3/collections/NS/NAME/versions/: the
// total the source reports and the versions on this page.
type VersionsPage struct {
	Count    int
	Versions []string
	Entries  int
}

// ParseVersionsPage decodes one page strictly. Entries whose version is not
// canonical are skipped and never advertised.
func ParseVersionsPage(data []byte) (VersionsPage, error) {
	if len(data) == 0 || len(data) > MaxPageBytes {
		return VersionsPage{}, ErrCollection
	}
	var page struct {
		Meta struct {
			Count *int `json:"count"`
		} `json:"meta"`
		Data []struct {
			Version string `json:"version"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &page) != nil || page.Meta.Count == nil || *page.Meta.Count < 0 || *page.Meta.Count > MaxListingVersions ||
		page.Data == nil || len(page.Data) > 1000 {
		return VersionsPage{}, ErrCollection
	}
	out := VersionsPage{Count: *page.Meta.Count, Entries: len(page.Data)}
	for _, v := range page.Data {
		if ValidVersion(v.Version) {
			out.Versions = append(out.Versions, v.Version)
		}
	}
	return out, nil
}

// VersionDetail is the part of GET v3/collections/NS/NAME/versions/V/ a
// client installs with: the artifact's SHA-256, size and download URL, the
// dependencies it resolves and the detached signatures it verifies.
type VersionDetail struct {
	Namespace    string            `json:"namespace"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URL          string            `json:"url"`
	Dependencies map[string]string `json:"dependencies"`
	Signatures   []Signature       `json:"signatures,omitempty"`
}

// Signature is a source's detached OpenPGP signature of a version's
// MANIFEST.json. cratectl passes it to clients, which verify it with their
// own keyring; it is never trusted here.
type Signature struct {
	Signature   string `json:"signature"`
	Fingerprint string `json:"pubkey_fingerprint"`
}

const (
	maxSignatures      = 8
	maxSignatureBytes  = 16 << 10
	armoredSignature   = "-----BEGIN PGP SIGNATURE-----"
	maxFingerprintSize = 128
)

func validSignatures(signatures []Signature) bool {
	if len(signatures) > maxSignatures {
		return false
	}
	for _, s := range signatures {
		if len(s.Signature) > maxSignatureBytes || !strings.HasPrefix(strings.TrimSpace(s.Signature), armoredSignature) || !utf8.ValidString(s.Signature) ||
			len(s.Fingerprint) > maxFingerprintSize || strings.ContainsAny(s.Fingerprint, "\x00\r\n") {
			return false
		}
	}
	return true
}

// Valid checks a detail names this collection version, a canonical SHA-256,
// a bounded size and dependencies with the manifest's rules. The URL is
// checked against the source by the caller.
func (d VersionDetail) Valid(namespace, name, version string) bool {
	if d.Namespace != namespace || d.Name != name || d.Version != version || !ValidName(namespace) || !ValidName(name) || !ValidVersion(version) ||
		!sumPattern.MatchString(d.Digest) || d.Size < 32 || d.Size > MaxArchiveBytes || d.URL == "" || len(d.URL) > 2048 ||
		!utf8.ValidString(d.URL) || d.Dependencies == nil || len(d.Dependencies) > maxDependencies || !validSignatures(d.Signatures) {
		return false
	}
	return validDependencies(d.Dependencies)
}

func validDependencies(dependencies map[string]string) bool {
	for dependency, versions := range dependencies {
		namespace, name, ok := strings.Cut(dependency, ".")
		if !ok || !ValidName(namespace) || !ValidName(name) || !rangePattern.MatchString(versions) {
			return false
		}
	}
	return true
}

// ParseVersionDetail decodes one upstream version detail for the named
// version. The download URL is returned as the source wrote it; it may be
// relative to the source's host.
func ParseVersionDetail(data []byte, namespace, name, version string) (VersionDetail, error) {
	if len(data) == 0 || len(data) > MaxPageBytes {
		return VersionDetail{}, ErrCollection
	}
	var detail struct {
		Namespace struct {
			Name string `json:"name"`
		} `json:"namespace"`
		Collection struct {
			Name string `json:"name"`
		} `json:"collection"`
		Version     string `json:"version"`
		DownloadURL string `json:"download_url"`
		Artifact    struct {
			Filename string `json:"filename"`
			SHA256   string `json:"sha256"`
			Size     int64  `json:"size"`
		} `json:"artifact"`
		Metadata struct {
			Dependencies map[string]string `json:"dependencies"`
		} `json:"metadata"`
		Signatures []struct {
			Signature   string `json:"signature"`
			Fingerprint string `json:"pubkey_fingerprint"`
		} `json:"signatures"`
	}
	if json.Unmarshal(data, &detail) != nil || detail.Artifact.Filename != FileName(namespace, name, version) {
		return VersionDetail{}, ErrCollection
	}
	out := VersionDetail{Namespace: detail.Namespace.Name, Name: detail.Collection.Name, Version: detail.Version, Digest: detail.Artifact.SHA256,
		Size: detail.Artifact.Size, URL: detail.DownloadURL, Dependencies: detail.Metadata.Dependencies}
	if out.Dependencies == nil {
		out.Dependencies = map[string]string{}
	}
	for _, s := range detail.Signatures {
		out.Signatures = append(out.Signatures, Signature{Signature: s.Signature, Fingerprint: s.Fingerprint})
	}
	if !out.Valid(namespace, name, version) {
		return VersionDetail{}, ErrCollection
	}
	return out, nil
}

// Binds reports whether an inspected artifact is the version a detail
// advertised: the same identity and exactly the dependencies clients resolved.
func (d VersionDetail) Binds(c Collection) bool {
	dependencies := c.Dependencies
	if dependencies == nil {
		dependencies = map[string]string{}
	}
	return c.Namespace == d.Namespace && c.Name == d.Name && c.Version == d.Version && maps.Equal(dependencies, d.Dependencies)
}

// PinnedPath locates a proxied artifact by the digest its detail advertised:
// sha256/DIGEST/NS-NAME-VERSION.tar.gz.
func PinnedPath(namespace, name, version, digest string) string {
	return "sha256/" + digest + "/" + FileName(namespace, name, version)
}

// ParsePinnedPath reverses PinnedPath for a canonical locator.
func ParsePinnedPath(p string) (namespace, name, version, digest string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 3 || parts[0] != "sha256" || !sumPattern.MatchString(parts[1]) {
		return "", "", "", "", false
	}
	namespace, name, version, ok = ParseFileName(parts[2])
	if !ok {
		return "", "", "", "", false
	}
	return namespace, name, version, parts[1], true
}
