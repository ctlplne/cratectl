// SPDX-License-Identifier: BUSL-1.1

// Package puppetmod reads Puppet module release archives (ADR 0115). It only
// reads metadata.json; nothing in a module is run.
package puppetmod

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/Masterminds/semver/v3"
)

const (
	MaxArchiveBytes  = 64 << 20
	MaxExpandedBytes = 512 << 20
	MaxEntries       = 20000
	MaxMetadataBytes = 256 << 10
	MaxDependencies  = 256
)

var ErrModule = errors.New("invalid puppet module release")

var (
	owner  = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	module = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	file   = regexp.MustCompile(`^v3/files/([a-z0-9]+)-([a-z][a-z0-9_]*)-([0-9A-Za-z.+-]+)\.tar\.gz$`)
)

// Coordinate names one release: OWNER-NAME at a SemVer version.
type Coordinate struct{ Owner, Name, Version string }

// Full is the Forge's OWNER-NAME form.
func (c Coordinate) Full() string { return c.Owner + "-" + c.Name }

// ValidOwnerPrefix reports a group namespace owner key: OWNER/ for every
// module of an owner, or OWNER/NAME/ for one module.
func ValidOwnerPrefix(prefix string) bool {
	rest, ok := strings.CutSuffix(prefix, "/")
	name, module, nested := strings.Cut(rest, "/")
	return ok && owner.MatchString(name) && (!nested || ModuleName(module))
}

// ModuleName reports a module name: a lowercase letter, then lowercase
// letters, digits and underscores.
func ModuleName(name string) bool { return module.MatchString(name) }

// FilePath is the release archive's path under the repository.
func (c Coordinate) FilePath() string { return "v3/files/" + c.Full() + "-" + c.Version + ".tar.gz" }

// ParseFullName splits OWNER-NAME or OWNER/NAME.
func ParseFullName(full string) (string, string, bool) {
	o, n, ok := strings.Cut(strings.Replace(full, "/", "-", 1), "-")
	return o, n, ok && owner.MatchString(o) && module.MatchString(n)
}

// ValidVersion accepts strict SemVer.
func ValidVersion(v string) bool {
	parsed, err := semver.StrictNewVersion(v)
	return err == nil && parsed.Original() == v && len(v) <= 64
}

// ParseFilePath recognizes FilePath exactly.
func ParseFilePath(p string) (Coordinate, bool) {
	m := file.FindStringSubmatch(p)
	if m == nil {
		return Coordinate{}, false
	}
	c := Coordinate{Owner: m[1], Name: m[2], Version: m[3]}
	if !owner.MatchString(c.Owner) || !module.MatchString(c.Name) || !ValidVersion(c.Version) || c.FilePath() != p {
		return Coordinate{}, false
	}
	return c, true
}

// Dependency is one metadata.json dependency.
type Dependency struct {
	Name               string `json:"name"`
	VersionRequirement string `json:"version_requirement,omitempty"`
}

// Metadata is the part of metadata.json cratectl checks; the document itself
// is kept as read.
type Metadata struct {
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	Dependencies []Dependency `json:"dependencies"`
}

// Check validates a metadata.json document against a coordinate.
func Check(document []byte, c Coordinate) (Metadata, error) {
	var m Metadata
	if len(document) > MaxMetadataBytes || !json.Valid(document) || json.Unmarshal(document, &m) != nil {
		return Metadata{}, ErrModule
	}
	o, n, ok := ParseFullName(m.Name)
	if !ok || o != c.Owner || n != c.Name || m.Version != c.Version || len(m.Dependencies) > MaxDependencies {
		return Metadata{}, ErrModule
	}
	for _, d := range m.Dependencies {
		if _, _, ok := ParseFullName(d.Name); !ok || len(d.VersionRequirement) > 256 || strings.ContainsAny(d.VersionRequirement, "\x00\r\n") {
			return Metadata{}, ErrModule
		}
	}
	return m, nil
}

// Inspect reads a gzip tar whose entries lie under one top-level directory
// holding a regular metadata.json that declares the coordinate, and returns
// that document.
func Inspect(ctx context.Context, input io.Reader, c Coordinate) ([]byte, error) {
	document, err := scan(ctx, input)
	if err != nil {
		return nil, err
	}
	if _, err := Check(document, c); err != nil {
		return nil, err
	}
	return document, nil
}

// Identify reads a release archive as Inspect does and returns the
// coordinate its metadata.json declares, for a publication that names no
// coordinate, such as the Forge's POST /v3/releases.
func Identify(ctx context.Context, input io.Reader) (Coordinate, []byte, error) {
	document, err := scan(ctx, input)
	if err != nil {
		return Coordinate{}, nil, err
	}
	var m Metadata
	if json.Unmarshal(document, &m) != nil {
		return Coordinate{}, nil, ErrModule
	}
	o, n, ok := ParseFullName(m.Name)
	c := Coordinate{Owner: o, Name: n, Version: m.Version}
	if !ok || !ValidVersion(m.Version) {
		return Coordinate{}, nil, ErrModule
	}
	if parsed, ok := ParseFilePath(c.FilePath()); !ok || parsed != c {
		return Coordinate{}, nil, ErrModule
	}
	if _, err := Check(document, c); err != nil {
		return Coordinate{}, nil, err
	}
	return c, document, nil
}

// scan checks a release archive's structure and returns its metadata.json.
func scan(ctx context.Context, input io.Reader) ([]byte, error) {
	compressed, err := gzip.NewReader(io.LimitReader(input, MaxArchiveBytes+1))
	if err != nil {
		return nil, ErrModule
	}
	compressed.Multistream(false)
	archive := tar.NewReader(io.LimitReader(compressed, MaxExpandedBytes+1))
	prefix := ""
	var document []byte
	for entries := 0; ; entries++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries >= MaxEntries {
			return nil, ErrModule
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		clean := path.Clean(name)
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(name, "\\\x00") {
			return nil, ErrModule
		}
		top, rest, _ := strings.Cut(clean, "/")
		if prefix == "" {
			prefix = top
		}
		if top != prefix || top == "." {
			return nil, ErrModule
		}
		if rest != "metadata.json" {
			continue
		}
		if header.Typeflag != tar.TypeReg || document != nil || header.Size > MaxMetadataBytes {
			return nil, ErrModule
		}
		if document, err = io.ReadAll(io.LimitReader(archive, MaxMetadataBytes+1)); err != nil || int64(len(document)) != header.Size {
			return nil, ErrModule
		}
	}
	if document == nil {
		return nil, ErrModule
	}
	return document, nil
}
