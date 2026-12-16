// SPDX-License-Identifier: BUSL-1.1

// Package vagrant checks Vagrant box archives (tar, optionally gzip, or
// zip, holding metadata.json at the top level) without unpacking their disk
// images, and renders box catalog metadata.
package vagrant

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxBoxBytes bounds one uploaded box.
	MaxBoxBytes = 64 << 30
	maxMetadata = 64 << 10
	// maxEntries bounds how many archive members are scanned for
	// metadata.json before the box is refused.
	maxEntries = 4096
)

// ErrBox reports a malformed box or coordinate.
var ErrBox = errors.New("invalid Vagrant box")

var (
	nameRule     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	versionRule  = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,3}$`)
	providerRule = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// Coordinate names one box file.
type Coordinate struct{ Org, Box, Version, Provider string }

// Path is ORG/BOX/VERSION/PROVIDER.box.
func (c Coordinate) Path() string {
	return c.Org + "/" + c.Box + "/" + c.Version + "/" + c.Provider + ".box"
}

// ParsePath reads a box file path.
func ParsePath(p string) (Coordinate, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || !strings.HasSuffix(parts[3], ".box") {
		return Coordinate{}, false
	}
	c := Coordinate{Org: parts[0], Box: parts[1], Version: parts[2], Provider: strings.TrimSuffix(parts[3], ".box")}
	return c, nameRule.MatchString(c.Org) && nameRule.MatchString(c.Box) && versionRule.MatchString(c.Version) && providerRule.MatchString(c.Provider)
}

// ParseCatalogPath reads ORG/BOX.
func ParseCatalogPath(p string) (string, string, bool) {
	org, box, ok := strings.Cut(p, "/")
	return org, box, ok && nameRule.MatchString(org) && nameRule.MatchString(box)
}

type metadata struct {
	Provider string `json:"provider"`
}

func checkMetadata(raw []byte, provider string) error {
	var m metadata
	if json.Unmarshal(raw, &m) != nil || m.Provider != provider {
		return ErrBox
	}
	return nil
}

// Inspect requires a box whose top-level metadata.json names provider.
func Inspect(r io.ReaderAt, size int64, provider string) error {
	if size < 32 || size > MaxBoxBytes {
		return ErrBox
	}
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil {
		return ErrBox
	}
	if string(magic[:]) == "PK\x03\x04" {
		z, err := zip.NewReader(r, size)
		if err != nil {
			return ErrBox
		}
		for _, f := range z.File {
			if strings.TrimPrefix(f.Name, "./") == "metadata.json" && f.UncompressedSize64 <= maxMetadata {
				rc, err := f.Open()
				if err != nil {
					return ErrBox
				}
				raw, err := io.ReadAll(io.LimitReader(rc, maxMetadata+1))
				rc.Close()
				if err != nil {
					return ErrBox
				}
				return checkMetadata(raw, provider)
			}
		}
		return ErrBox
	}
	var stream io.Reader = bufio.NewReader(io.NewSectionReader(r, 0, size))
	if magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(stream)
		if err != nil {
			return ErrBox
		}
		stream = z
	}
	tr := tar.NewReader(stream)
	for n := 0; n < maxEntries; n++ {
		h, err := tr.Next()
		if err != nil {
			return ErrBox
		}
		if strings.TrimPrefix(h.Name, "./") == "metadata.json" {
			if h.Size > maxMetadata {
				return ErrBox
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxMetadata+1))
			if err != nil {
				return ErrBox
			}
			return checkMetadata(raw, provider)
		}
	}
	return ErrBox
}

// Provider is one catalog provider entry.
type Provider struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	ChecksumType string `json:"checksum_type"`
	Checksum     string `json:"checksum"`
}

// Version is one catalog version.
type Version struct {
	Version   string     `json:"version"`
	Providers []Provider `json:"providers"`
}

// Catalog is Vagrant's box metadata document.
type Catalog struct {
	Name     string    `json:"name"`
	Versions []Version `json:"versions"`
}

func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// File is one stored box file for a catalog.
type File struct {
	Coordinate
	SHA256 string
}

// BuildCatalog renders org/box's catalog from its files; base is the URL
// prefix that a box path is appended to. The first file for a version and
// provider wins.
func BuildCatalog(org, box, base string, files []File) Catalog {
	byVersion := map[string]*Version{}
	seen := map[string]bool{}
	for _, f := range files {
		key := f.Version + "/" + f.Provider
		if f.Org != org || f.Box != box || seen[key] {
			continue
		}
		seen[key] = true
		v := byVersion[f.Version]
		if v == nil {
			v = &Version{Version: f.Version}
			byVersion[f.Version] = v
		}
		v.Providers = append(v.Providers, Provider{Name: f.Provider, URL: base + f.Path(), ChecksumType: "sha256", Checksum: f.SHA256})
	}
	out := Catalog{Name: org + "/" + box, Versions: []Version{}}
	for _, v := range byVersion {
		sort.Slice(v.Providers, func(i, j int) bool { return v.Providers[i].Name < v.Providers[j].Name })
		out.Versions = append(out.Versions, *v)
	}
	sort.Slice(out.Versions, func(i, j int) bool { return versionLess(out.Versions[i].Version, out.Versions[j].Version) })
	return out
}

// MaxCatalogBytes bounds an upstream catalog document.
const MaxCatalogBytes = 4 << 20

// UpstreamBox is a box file an upstream catalog offers with a SHA-256.
type UpstreamBox struct {
	Coordinate
	URL, SHA256 string
}

// ParseUpstreamCatalog reads an upstream catalog for org/box, keeping only
// well-formed versions and providers whose checksum is a SHA-256: a proxy
// admits box bytes by that digest.
func ParseUpstreamCatalog(raw []byte, org, box string) ([]UpstreamBox, error) {
	if len(raw) > MaxCatalogBytes {
		return nil, ErrBox
	}
	var c Catalog
	if err := json.Unmarshal(raw, &c); err != nil || !strings.EqualFold(c.Name, org+"/"+box) {
		return nil, ErrBox
	}
	out := []UpstreamBox{}
	for _, v := range c.Versions {
		for _, p := range v.Providers {
			b := UpstreamBox{Coordinate: Coordinate{Org: org, Box: box, Version: v.Version, Provider: p.Name}, URL: p.URL, SHA256: strings.ToLower(p.Checksum)}
			if _, ok := ParsePath(b.Path()); !ok || !strings.EqualFold(p.ChecksumType, "sha256") || !sha256Rule.MatchString(b.SHA256) ||
				!(strings.HasPrefix(p.URL, "https://") || strings.HasPrefix(p.URL, "http://")) || len(out) >= 10000 {
				continue
			}
			out = append(out, b)
		}
	}
	return out, nil
}

var sha256Rule = regexp.MustCompile(`^[0-9a-f]{64}$`)
