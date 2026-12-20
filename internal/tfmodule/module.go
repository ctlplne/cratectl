// SPDX-License-Identifier: BUSL-1.1

// Package tfmodule reads Terraform/OpenTofu module packages: registry
// addresses, versions and bounded inspection of a module archive. It never
// parses or evaluates configuration; files are checked as inert members.
package tfmodule

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/gitarchive"
	"github.com/Masterminds/semver/v3"
)

const MaxArchiveBytes int64 = 64 << 20
const maxExpandedBytes int64 = 256 << 20
const maxMembers = 20000
const maxRootFiles = 64

// ArchiveDirectory holds every published module archive, keyed by the
// lowercase address so case variants share one coordinate.
const ArchiveDirectory = "modules/"

var ErrModule = errors.New("invalid or unsupported Terraform module package")

var namePattern = regexp.MustCompile(`^[0-9A-Za-z](?:[0-9A-Za-z_-]{0,62}[0-9A-Za-z])?$`)
var systemPattern = regexp.MustCompile(`^[0-9a-z]{1,64}$`)

// Address is a module registry address within one repository. Namespace,
// name and system compare without case; Key is the canonical lowercase form.
type Address struct {
	Namespace, Name, System string
}

func ParseAddress(namespace, name, system string) (Address, bool) {
	if !namePattern.MatchString(namespace) || !namePattern.MatchString(name) || !systemPattern.MatchString(strings.ToLower(system)) {
		return Address{}, false
	}
	return Address{Namespace: namespace, Name: name, System: system}, true
}

func (a Address) Key() string {
	return strings.ToLower(a.Namespace) + "/" + strings.ToLower(a.Name) + "/" + strings.ToLower(a.System)
}

// ValidVersion accepts strict SemVer 2 without a leading v.
func ValidVersion(version string) bool {
	if len(version) > 128 || strings.HasPrefix(version, "v") {
		return false
	}
	_, err := semver.StrictNewVersion(version)
	return err == nil
}

func ArchivePath(a Address, version string) string {
	return ArchiveDirectory + a.Key() + "/" + version + ".tar.gz"
}

// ParseArchivePath reverses ArchivePath for a canonical stored path.
func ParseArchivePath(p string) (Address, string, bool) {
	parts := strings.Split(strings.TrimPrefix(p, ArchiveDirectory), "/")
	if !strings.HasPrefix(p, ArchiveDirectory) || len(parts) != 4 || !strings.HasSuffix(parts[3], ".tar.gz") {
		return Address{}, "", false
	}
	a, ok := ParseAddress(parts[0], parts[1], parts[2])
	version := strings.TrimSuffix(parts[3], ".tar.gz")
	if !ok || a.Key() != parts[0]+"/"+parts[1]+"/"+parts[2] || !ValidVersion(version) {
		return Address{}, "", false
	}
	return a, version, true
}

// Inspect reads a gzip-compressed tar module archive within bounds. Members
// must be regular files or directories with contained, unique names; the
// archive root must hold at least one .tf or .tf.json file. It returns the
// root configuration file names.
func Inspect(ctx context.Context, archive io.Reader, size int64) ([]string, error) {
	root, _, err := inspect(ctx, archive, size, false, "")
	return root, err
}

// InspectGitArchive reads a git host's archive of a module's repository, as
// GitSource names it, within the same bounds. Every member lies under one
// top directory, which the host names after the repository and ref, and the
// pax global header that carries the commit ID is skipped. The module is dir
// within that directory, or the directory itself when dir is empty, and must
// hold at least one .tf or .tf.json file. It returns the module's
// configuration file names and its directory within the archive, which a
// client addresses with go-getter's // syntax.
func InspectGitArchive(ctx context.Context, archive io.Reader, size int64, dir string) ([]string, string, error) {
	if dir != "" && !ValidDirectory(dir) {
		return nil, "", ErrModule
	}
	return inspect(ctx, archive, size, true, dir)
}

func inspect(ctx context.Context, archive io.Reader, size int64, git bool, dir string) ([]string, string, error) {
	if size < 32 || size > MaxArchiveBytes {
		return nil, "", ErrModule
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return nil, "", ErrModule
	}
	expanded := &boundedReader{reader: z, limit: maxExpandedBytes}
	reader := tar.NewReader(expanded)
	seen := map[string]bool{}
	var root []string
	top, module := "", ""
	for members := 0; ; members++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || members >= maxMembers {
			return nil, "", ErrModule
		}
		if git && header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		if header.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		folded := strings.ToLower(name)
		if name == "" || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		if strings.Contains(name, "\\") || path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") ||
			!utf8.ValidString(name) || seen[folded] {
			return nil, "", ErrModule
		}
		seen[folded] = true
		if git {
			first, _, _ := strings.Cut(name, "/")
			if top == "" {
				top, module = first, first
				if dir != "" {
					module = first + "/" + dir
				}
			}
			if first != top {
				return nil, "", ErrModule
			}
		}
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			parent, base := path.Split(name)
			if strings.TrimSuffix(parent, "/") == module && (strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tf.json")) {
				if len(root) == maxRootFiles {
					return nil, "", ErrModule
				}
				root = append(root, base)
			}
		default:
			return nil, "", ErrModule
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			return nil, "", ErrModule
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return nil, "", ErrModule
	}
	if z.Close() != nil || len(root) == 0 {
		return nil, "", ErrModule
	}
	slices.Sort(root)
	return root, module, nil
}

var directorySegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$`)

// ValidDirectory accepts a module's directory within an archive: a clean
// relative path of at most 1024 bytes whose segments are names, never . or
// .. or hidden.
func ValidDirectory(dir string) bool {
	if dir == "" || len(dir) > 1024 || path.Clean(dir) != dir {
		return false
	}
	for _, segment := range strings.Split(dir, "/") {
		if !directorySegment.MatchString(segment) {
			return false
		}
	}
	return true
}

// GitSource reads a module download location in go-getter's git form, as
// public registries answer for modules kept in git:
// git::https://HOST/OWNER/REPO[.git][//DIR]?ref=REF. It returns the archive
// of REF on a host with GitHub's archive layout under one of prefixes, and
// DIR. A full commit ID is archived as that commit and any other ref as a
// tag, so a branch, which moves, is never followed. No other query
// parameter, getter, scheme or embedded credential is accepted.
func GitSource(prefixes []string, location string) (string, string, bool) {
	rest, ok := strings.CutPrefix(location, "git::")
	if !ok || len(location) > 2048 {
		return "", "", false
	}
	u, err := url.Parse(rest)
	if err != nil || u.Scheme != "https" || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" || u.ForceQuery {
		return "", "", false
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) != 1 || len(query["ref"]) != 1 {
		return "", "", false
	}
	ref := query.Get("ref")
	repository, dir, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "//")
	if dir != "" && !ValidDirectory(dir) {
		return "", "", false
	}
	u.Path, u.RawQuery = "/"+repository, ""
	var archive string
	if gitarchive.Commit(ref) {
		archive, ok = gitarchive.URL(prefixes, u.String(), "", ref)
	} else {
		archive, ok = gitarchive.URL(prefixes, u.String(), ref, "")
	}
	return archive, dir, ok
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
		return n, ErrModule
	}
	return n, err
}
