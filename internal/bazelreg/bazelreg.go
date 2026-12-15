// SPDX-License-Identifier: BUSL-1.1

// Package bazelreg reads Bazel module source archives for hosted registries
// (ADR 0112). It never evaluates Starlark: it reads MODULE.bazel as bytes and
// extracts the module() call's name and version string literals.
package bazelreg

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
)

const (
	MaxArchiveBytes    = 256 << 20
	MaxExpandedBytes   = 1 << 30
	MaxEntries         = 100000
	MaxModuleFileBytes = 256 << 10
)

var ErrModule = errors.New("invalid bazel module archive")

var (
	moduleName    = regexp.MustCompile(`^[a-z]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	moduleVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)
	moduleCall    = regexp.MustCompile(`(?m)^module\s*\(`)
	nameArg       = regexp.MustCompile(`(?:^|[\s,(])name\s*=\s*"([^"\\\n]*)"`)
	versionArg    = regexp.MustCompile(`(?:^|[\s,(])version\s*=\s*"([^"\\\n]*)"`)
)

// Coordinate names one module version.
type Coordinate struct{ Name, Version string }

func ValidName(name string) bool       { return moduleName.MatchString(name) }
func ValidVersion(version string) bool { return moduleVersion.MatchString(version) }

// ArchivePath is a version's stored source archive.
func ArchivePath(c Coordinate) string {
	return "archives/" + c.Name + "/" + c.Version + "/" + c.Name + "-" + c.Version + ".tar.gz"
}

// ParseArchivePath recognizes ArchivePath exactly.
func ParseArchivePath(p string) (Coordinate, bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0] != "archives" {
		return Coordinate{}, false
	}
	c := Coordinate{Name: parts[1], Version: parts[2]}
	if !ValidName(c.Name) || !ValidVersion(c.Version) || ArchivePath(c) != p {
		return Coordinate{}, false
	}
	return c, true
}

// Module is what a registry serves about one archive besides its bytes.
type Module struct {
	ModuleFile  []byte
	StripPrefix string
}

// Inspect reads a gzip tar archive whose entries all lie under one top-level
// directory holding a regular MODULE.bazel that declares the coordinate.
func Inspect(ctx context.Context, input io.Reader, c Coordinate) (Module, error) {
	if !ValidName(c.Name) || !ValidVersion(c.Version) {
		return Module{}, ErrModule
	}
	compressed, err := gzip.NewReader(io.LimitReader(input, MaxArchiveBytes+1))
	if err != nil {
		return Module{}, ErrModule
	}
	compressed.Multistream(false)
	archive := tar.NewReader(io.LimitReader(compressed, MaxExpandedBytes+1))
	var out Module
	prefix := ""
	found := false
	for entries := 0; ; entries++ {
		if ctx.Err() != nil {
			return Module{}, ctx.Err()
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || entries >= MaxEntries {
			return Module{}, ErrModule
		}
		name := strings.TrimPrefix(header.Name, "./")
		if strings.HasPrefix(name, "pax_global_header") || header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		clean := path.Clean(name)
		if name == "" || strings.HasPrefix(name, "/") || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(name, "\\\x00") {
			return Module{}, ErrModule
		}
		top, rest, _ := strings.Cut(clean, "/")
		if prefix == "" {
			prefix = top
		}
		if top != prefix || top == "." {
			return Module{}, ErrModule
		}
		if rest != "MODULE.bazel" {
			continue
		}
		if header.Typeflag != tar.TypeReg || found || header.Size > MaxModuleFileBytes {
			return Module{}, ErrModule
		}
		data, err := io.ReadAll(io.LimitReader(archive, MaxModuleFileBytes+1))
		if err != nil || int64(len(data)) != header.Size {
			return Module{}, ErrModule
		}
		out.ModuleFile, found = data, true
	}
	if !found || prefix == "" {
		return Module{}, ErrModule
	}
	name, version, ok := DeclaredModule(out.ModuleFile)
	if !ok || name != c.Name || version != c.Version {
		return Module{}, ErrModule
	}
	out.StripPrefix = prefix
	return out, nil
}

// DeclaredModule returns the name and version literals of a MODULE.bazel
// file's top-level module() call. Comments are ignored; anything it cannot
// read as plain string literals is refused.
func DeclaredModule(data []byte) (string, string, bool) {
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		if n := strings.IndexByte(line, '#'); n >= 0 && !strings.Contains(line[:n], `"`) {
			line = line[:n]
		}
		b.WriteString(line + "\n")
	}
	text := b.String()
	calls := moduleCall.FindAllStringIndex(text, -1)
	if len(calls) != 1 {
		return "", "", false
	}
	end := strings.IndexByte(text[calls[0][1]:], ')')
	if end < 0 {
		return "", "", false
	}
	args := text[calls[0][1] : calls[0][1]+end]
	name := nameArg.FindAllStringSubmatch(args, -1)
	version := versionArg.FindAllStringSubmatch(args, -1)
	if len(name) != 1 || len(version) != 1 {
		return "", "", false
	}
	return name[0][1], version[0][1], true
}
