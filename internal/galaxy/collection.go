// SPDX-License-Identifier: BUSL-1.1

// Package galaxy reads Ansible collection artifacts as ansible-galaxy builds
// them: a gzip tar holding MANIFEST.json, FILES.json and the collection
// files. It never runs collection content; members are checked as inert files
// and bound to the checksums the manifests declare.
package galaxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/Masterminds/semver/v3"
)

const (
	MaxArchiveBytes  int64 = 128 << 20
	maxExpandedBytes int64 = 512 << 20
	maxMembers             = 20000
	maxManifestBytes       = 4 << 20
	maxDependencies        = 100
	// Directory holds every published artifact: collections/NS-NAME-VERSION.tar.gz.
	Directory = "collections/"
	manifest  = "MANIFEST.json"
	files     = "FILES.json"
)

var ErrCollection = errors.New("invalid or unsupported ansible collection")

var (
	namePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	rangePattern = regexp.MustCompile(`^[ -~]{1,256}$`)
	sumPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func ValidName(name string) bool {
	return namePattern.MatchString(name) && !strings.Contains(name, "__")
}

// ValidVersion accepts a canonical semantic version, as Galaxy requires.
func ValidVersion(version string) bool {
	if len(version) > 128 {
		return false
	}
	v, err := semver.StrictNewVersion(version)
	return err == nil && v.Original() == version && v.String() == version
}

// FileName is the artifact name ansible-galaxy builds and Galaxy serves.
func FileName(namespace, name, version string) string {
	return namespace + "-" + name + "-" + version + ".tar.gz"
}

func ArtifactPath(namespace, name, version string) string {
	return Directory + FileName(namespace, name, version)
}

// ParseFileName reverses FileName. Namespaces and names hold no hyphen, so
// the first two hyphens delimit them; the version may contain more.
func ParseFileName(file string) (string, string, string, bool) {
	stem, ok := strings.CutSuffix(file, ".tar.gz")
	namespace, rest, found := strings.Cut(stem, "-")
	name, version, found2 := strings.Cut(rest, "-")
	if !ok || !found || !found2 || !ValidName(namespace) || !ValidName(name) || !ValidVersion(version) {
		return "", "", "", false
	}
	return namespace, name, version, true
}

func ParseArtifactPath(p string) (string, string, string, bool) {
	file, ok := strings.CutPrefix(p, Directory)
	if !ok || strings.Contains(file, "/") {
		return "", "", "", false
	}
	return ParseFileName(file)
}

// Collection is the identity and dependencies a collection's MANIFEST.json
// declares, checked against its files.
type Collection struct {
	Namespace    string            `json:"namespace"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
	Description  string            `json:"description,omitempty"`
}

type fileEntry struct {
	Name     string  `json:"name"`
	Type     string  `json:"ftype"`
	SumType  *string `json:"chksum_type"`
	SHA256   *string `json:"chksum_sha256"`
	Format   any     `json:"format,omitempty"`
	Unknown_ any     `json:",unknown"`
}

type member struct {
	kind byte
	sum  string
	link string
}

// Inspect reads a collection artifact within bounds. Members must be regular
// files, directories or contained relative symlinks with distinct names.
// FILES.json must hash to the checksum MANIFEST.json records, list every
// other member, and give each file the SHA-256 of its bytes (of its target,
// for a symlink).
func Inspect(ctx context.Context, archive io.Reader, size int64) (Collection, error) {
	c, _, err := inspectArchive(ctx, archive, size)
	return c, err
}

// Manifest inspects a collection artifact as Inspect does and returns the
// exact bytes of its MANIFEST.json, which a collection signature covers.
func Manifest(ctx context.Context, archive io.Reader, size int64) (Collection, []byte, error) {
	return inspectArchive(ctx, archive, size)
}

func inspectArchive(ctx context.Context, archive io.Reader, size int64) (Collection, []byte, error) {
	if size < 32 || size > MaxArchiveBytes {
		return Collection{}, nil, ErrCollection
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return Collection{}, nil, ErrCollection
	}
	expanded := &boundedReader{reader: z, limit: maxExpandedBytes}
	reader := tar.NewReader(expanded)
	members := map[string]member{}
	var manifestJSON, filesJSON []byte
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return Collection{}, nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || count >= maxMembers {
			return Collection{}, nil, ErrCollection
		}
		name := strings.TrimPrefix(header.Name, "./")
		if header.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if name == "" || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		if !memberName(name) {
			return Collection{}, nil, ErrCollection
		}
		if _, dup := members[name]; dup {
			return Collection{}, nil, ErrCollection
		}
		switch header.Typeflag {
		case tar.TypeDir:
			members[name] = member{kind: tar.TypeDir}
		case tar.TypeSymlink:
			target := path.Join(path.Dir(name), header.Linkname)
			if header.Linkname == "" || path.IsAbs(header.Linkname) || strings.Contains(header.Linkname, "\\") || !memberName(target) {
				return Collection{}, nil, ErrCollection
			}
			members[name] = member{kind: tar.TypeSymlink, link: target}
		case tar.TypeReg:
			h := crypt.CompatibilityHash("sha256")
			var body bytes.Buffer
			var sink io.Writer = h
			if name == manifest || name == files {
				if header.Size < 2 || header.Size > maxManifestBytes {
					return Collection{}, nil, ErrCollection
				}
				sink = io.MultiWriter(h, &body)
			}
			if n, err := io.Copy(sink, reader); err != nil || n != header.Size {
				return Collection{}, nil, ErrCollection
			}
			switch name {
			case manifest:
				manifestJSON = body.Bytes()
			case files:
				filesJSON = body.Bytes()
			}
			members[name] = member{kind: tar.TypeReg, sum: hex.EncodeToString(h.Sum(nil))}
		default:
			return Collection{}, nil, ErrCollection
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return Collection{}, nil, ErrCollection
	}
	if z.Close() != nil || manifestJSON == nil || filesJSON == nil {
		return Collection{}, nil, ErrCollection
	}
	c, err := verify(manifestJSON, filesJSON, members)
	if err != nil {
		return Collection{}, nil, err
	}
	return c, manifestJSON, nil
}

func memberName(name string) bool {
	return len(name) <= 1024 && utf8.ValidString(name) && !strings.Contains(name, "\\") && !path.IsAbs(name) &&
		path.Clean(name) == name && name != "." && name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\x00\r\n")
}

func verify(manifestJSON, filesJSON []byte, members map[string]member) (Collection, error) {
	var m struct {
		Info struct {
			Namespace    string            `json:"namespace"`
			Name         string            `json:"name"`
			Version      string            `json:"version"`
			Dependencies map[string]string `json:"dependencies"`
			Description  *string           `json:"description"`
		} `json:"collection_info"`
		FileManifest struct {
			Name    string `json:"name"`
			Type    string `json:"ftype"`
			SumType string `json:"chksum_type"`
			SHA256  string `json:"chksum_sha256"`
		} `json:"file_manifest_file"`
		Format int `json:"format"`
	}
	if json.Unmarshal(manifestJSON, &m) != nil || m.Format != 1 || !ValidName(m.Info.Namespace) || !ValidName(m.Info.Name) ||
		!ValidVersion(m.Info.Version) || len(m.Info.Dependencies) > maxDependencies ||
		m.FileManifest.Name != files || m.FileManifest.Type != "file" || m.FileManifest.SumType != "sha256" ||
		members[files].sum != m.FileManifest.SHA256 {
		return Collection{}, ErrCollection
	}
	for dependency, versions := range m.Info.Dependencies {
		namespace, name, ok := strings.Cut(dependency, ".")
		if !ok || !ValidName(namespace) || !ValidName(name) || !rangePattern.MatchString(versions) {
			return Collection{}, ErrCollection
		}
	}
	var listing struct {
		Files  []fileEntry `json:"files"`
		Format int         `json:"format"`
	}
	if json.Unmarshal(filesJSON, &listing) != nil || listing.Format != 1 || len(listing.Files) > maxMembers {
		return Collection{}, ErrCollection
	}
	listed := map[string]bool{manifest: true, files: true}
	for _, entry := range listing.Files {
		if entry.Name == "." && entry.Type == "dir" {
			continue
		}
		if !memberName(entry.Name) || listed[entry.Name] {
			return Collection{}, ErrCollection
		}
		listed[entry.Name] = true
		found, ok := members[entry.Name]
		if !ok {
			return Collection{}, ErrCollection
		}
		target := found
		if found.kind == tar.TypeSymlink {
			if target, ok = members[found.link]; !ok || target.kind == tar.TypeSymlink {
				return Collection{}, ErrCollection
			}
		}
		switch entry.Type {
		case "dir":
			if target.kind != tar.TypeDir || entry.SHA256 != nil && *entry.SHA256 != "" {
				return Collection{}, ErrCollection
			}
		case "file":
			if target.kind != tar.TypeReg || entry.SumType == nil || *entry.SumType != "sha256" || entry.SHA256 == nil ||
				!sumPattern.MatchString(*entry.SHA256) || *entry.SHA256 != target.sum {
				return Collection{}, ErrCollection
			}
		default:
			return Collection{}, ErrCollection
		}
	}
	for name := range members {
		if !listed[name] {
			return Collection{}, ErrCollection
		}
	}
	c := Collection{Namespace: m.Info.Namespace, Name: m.Info.Name, Version: m.Info.Version, Dependencies: m.Info.Dependencies}
	if c.Dependencies == nil {
		c.Dependencies = map[string]string{}
	}
	if m.Info.Description != nil && len(*m.Info.Description) <= 1024 && utf8.ValidString(*m.Info.Description) {
		c.Description = *m.Info.Description
	}
	return c, nil
}

type boundedReader struct {
	reader io.Reader
	read   int64
	limit  int64
}

func (r *boundedReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.read += int64(n)
	if r.read > r.limit {
		return n, ErrCollection
	}
	return n, err
}
