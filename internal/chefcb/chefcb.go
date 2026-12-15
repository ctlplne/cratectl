// SPDX-License-Identifier: BUSL-1.1

// Package chefcb reads Chef cookbook archives (ADR 0118). It reads
// metadata.json as JSON and never evaluates metadata.rb or anything else.
package chefcb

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
)

const (
	MaxArchiveBytes  = 64 << 20
	MaxExpandedBytes = 512 << 20
	MaxEntries       = 20000
	MaxMetadataBytes = 256 << 10
	MaxDependencies  = 256
)

var ErrCookbook = errors.New("invalid chef cookbook")

var (
	cookbookName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	version      = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8}))?$`)
	constraint   = regexp.MustCompile(`^(?:(?:=|>=|>|<=|<|~>)\s*)?(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2}$`)
)

func ValidName(name string) bool { return cookbookName.MatchString(name) }
func ValidVersion(v string) bool { return version.MatchString(v) }

// Coordinate names one cookbook version.
type Coordinate struct{ Name, Version string }

// ArchivePath is a version's stored archive.
func (c Coordinate) ArchivePath() string {
	return "cookbooks/" + c.Name + "/" + c.Version + "/" + c.Name + "-" + c.Version + ".tar.gz"
}

// ParseArchivePath recognizes ArchivePath exactly.
func ParseArchivePath(p string) (Coordinate, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0] != "cookbooks" {
		return Coordinate{}, false
	}
	c := Coordinate{Name: parts[1], Version: parts[2]}
	return c, ValidName(c.Name) && ValidVersion(c.Version) && c.ArchivePath() == p
}

// Metadata is the part of metadata.json cratectl checks.
type Metadata struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
}

// Check validates a metadata.json document against a coordinate.
func Check(document []byte, c Coordinate) (Metadata, error) {
	var m Metadata
	if len(document) > MaxMetadataBytes || json.Unmarshal(document, &m) != nil || m.Name != c.Name || m.Version != c.Version || len(m.Dependencies) > MaxDependencies {
		return Metadata{}, ErrCookbook
	}
	for name, want := range m.Dependencies {
		if !ValidName(name) || !constraint.MatchString(strings.TrimSpace(want)) {
			return Metadata{}, ErrCookbook
		}
	}
	return m, nil
}

// Inspect reads a gzip tar whose entries lie under one top-level directory
// holding a regular metadata.json for the coordinate, and returns it.
func Inspect(ctx context.Context, input io.Reader, c Coordinate) ([]byte, error) {
	compressed, err := gzip.NewReader(io.LimitReader(input, MaxArchiveBytes+1))
	if err != nil {
		return nil, ErrCookbook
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
			return nil, ErrCookbook
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		clean := path.Clean(name)
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(name, "\\\x00") {
			return nil, ErrCookbook
		}
		top, rest, _ := strings.Cut(clean, "/")
		if prefix == "" {
			prefix = top
		}
		if top != prefix || top == "." {
			return nil, ErrCookbook
		}
		if rest != "metadata.json" {
			continue
		}
		if header.Typeflag != tar.TypeReg || document != nil || header.Size > MaxMetadataBytes {
			return nil, ErrCookbook
		}
		if document, err = io.ReadAll(io.LimitReader(archive, MaxMetadataBytes+1)); err != nil || int64(len(document)) != header.Size {
			return nil, ErrCookbook
		}
	}
	if document == nil {
		return nil, ErrCookbook
	}
	if _, err := Check(document, c); err != nil {
		return nil, err
	}
	return document, nil
}
