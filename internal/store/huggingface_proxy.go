// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"bytes"
	"encoding/json/v2"
	"path"
	"regexp"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/hfhub"
)

// Hugging Face proxies (ADR 0110) cache a revision catalog per requested
// revision and each file's verified bytes under a pinned object path.
const (
	HFProxyCatalogMedia = "application/vnd.cratectl.hf-proxy-catalog+json"
	HFProxyCatalogBytes = 16 << 20
)

var hfBlobOrSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HFProxyCatalog is the upstream commit a revision resolved to and its files.
// A file's SHA-256 is known up front only for LFS files.
type HFProxyCatalog struct {
	Commit string       `json:"commit"`
	Files  []hfhub.File `json:"files"`
}

// HFProxyRevisionPath is where the catalog of one requested revision lives.
func HFProxyRevisionPath(kind, id, revision string) (string, bool) {
	plural, ok := hfhub.Plural(kind)
	if !ok || !hfhub.ValidRepoID(id) || revision != hfhub.Branch && !hfhub.CommitID.MatchString(revision) {
		return "", false
	}
	return "hf-proxy/" + plural + "/" + id + "/revisions/" + revision, true
}

// HFProxyObjectPath is where a file's verified bytes are cached: by SHA-256
// when the tree gave it, otherwise by git blob ID.
func HFProxyObjectPath(kind, id string, f hfhub.File) string {
	plural, _ := hfhub.Plural(kind)
	if f.LFS {
		return "hf-proxy/" + plural + "/" + id + "/objects/sha256/" + f.SHA256
	}
	return "hf-proxy/" + plural + "/" + id + "/objects/blob/" + f.BlobID
}

// Validate checks a catalog the way hosted commits are checked, except that a
// regular file's SHA-256 is not known until its bytes are fetched.
func (c HFProxyCatalog) Validate() error {
	if !hfhub.CommitID.MatchString(c.Commit) || len(c.Files) > hfhub.MaxFiles {
		return hfhub.ErrHub
	}
	for n, f := range c.Files {
		if !hfhub.ValidPath(f.Path) || f.Size < 0 || !hfhub.CommitID.MatchString(f.BlobID) ||
			f.LFS != (f.SHA256 != "") || f.LFS && !hfBlobOrSHA.MatchString(f.SHA256) || !f.LFS && f.Size >= hfhub.RegularLimit {
			return hfhub.ErrHub
		}
		if n > 0 && c.Files[n-1].Path >= f.Path {
			return hfhub.ErrHub
		}
	}
	for n := range c.Files {
		for dir := path.Dir(c.Files[n].Path); dir != "."; dir = path.Dir(dir) {
			if _, found := slices.BinarySearchFunc(c.Files, dir, func(f hfhub.File, p string) int { return strings.Compare(f.Path, p) }); found {
				return hfhub.ErrHub
			}
		}
	}
	return nil
}

// EncodeHFProxyCatalog sorts and validates a catalog and returns its
// canonical bytes.
func EncodeHFProxyCatalog(c HFProxyCatalog) ([]byte, error) {
	if c.Files == nil {
		c.Files = []hfhub.File{}
	}
	slices.SortFunc(c.Files, func(a, b hfhub.File) int { return strings.Compare(a.Path, b.Path) })
	if err := c.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(c, json.Deterministic(true))
	if err != nil || len(data) > HFProxyCatalogBytes {
		return nil, hfhub.ErrHub
	}
	return data, nil
}

// DecodeHFProxyCatalog reads stored catalog bytes, which must be canonical.
func DecodeHFProxyCatalog(data []byte) (HFProxyCatalog, error) {
	var c HFProxyCatalog
	if len(data) > HFProxyCatalogBytes || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil {
		return HFProxyCatalog{}, hfhub.ErrHub
	}
	again, err := EncodeHFProxyCatalog(c)
	if err != nil || !bytes.Equal(again, data) {
		return HFProxyCatalog{}, hfhub.ErrHub
	}
	return c, nil
}

// Tracked views the catalog as a commit for lookups and tree listings.
func (c HFProxyCatalog) Tracked() hfhub.Commit { return hfhub.Commit{Files: c.Files} }

// Object finds the file a cached object path names.
func (c HFProxyCatalog) Object(kind, id, objectPath string) (hfhub.File, bool) {
	for _, f := range c.Files {
		if HFProxyObjectPath(kind, id, f) == objectPath {
			return f, true
		}
	}
	return hfhub.File{}, false
}

// ParseHFProxyPath splits a proxy artifact path into its repository and
// whether it names a revision catalog or a cached object.
func ParseHFProxyPath(p string) (kind, id, rest string, ok bool) {
	parts := strings.SplitN(p, "/", 5)
	if len(parts) != 5 || parts[0] != "hf-proxy" {
		return "", "", "", false
	}
	kind = map[string]string{"models": "model", "datasets": "dataset"}[parts[1]]
	id = parts[2] + "/" + parts[3]
	if kind == "" || !hfhub.ValidRepoID(id) {
		return "", "", "", false
	}
	return kind, id, parts[4], true
}

// ValidateHFProxyArtifact accepts a proxy's cached catalog or object.
func ValidateHFProxyArtifact(a Artifact) error {
	kind, id, rest, ok := ParseHFProxyPath(a.Path)
	if !ok || !uploadDigest.MatchString(a.Digest) || a.Size < 0 {
		return ErrConflict
	}
	switch {
	case strings.HasPrefix(rest, "revisions/"):
		revision := strings.TrimPrefix(rest, "revisions/")
		if want, ok := HFProxyRevisionPath(kind, id, revision); !ok || want != a.Path || a.MediaType != HFProxyCatalogMedia || a.Size > HFProxyCatalogBytes {
			return ErrConflict
		}
	case strings.HasPrefix(rest, "objects/sha256/"):
		if strings.TrimPrefix(rest, "objects/sha256/") != a.Digest || a.MediaType != HFObjectMedia {
			return ErrConflict
		}
	case strings.HasPrefix(rest, "objects/blob/"):
		if !hfhub.CommitID.MatchString(strings.TrimPrefix(rest, "objects/blob/")) || a.MediaType != HFObjectMedia || a.Size >= hfhub.RegularLimit {
			return ErrConflict
		}
	default:
		return ErrConflict
	}
	return nil
}
