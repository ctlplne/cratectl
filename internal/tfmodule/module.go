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
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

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
	if size < 32 || size > MaxArchiveBytes {
		return nil, ErrModule
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return nil, ErrModule
	}
	expanded := &boundedReader{reader: z, limit: maxExpandedBytes}
	reader := tar.NewReader(expanded)
	seen := map[string]bool{}
	var root []string
	for members := 0; ; members++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || members >= maxMembers {
			return nil, ErrModule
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
			return nil, ErrModule
		}
		seen[folded] = true
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			if !strings.Contains(name, "/") && (strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tf.json")) {
				if len(root) == maxRootFiles {
					return nil, ErrModule
				}
				root = append(root, name)
			}
		default:
			return nil, ErrModule
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			return nil, ErrModule
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return nil, ErrModule
	}
	if z.Close() != nil || len(root) == 0 {
		return nil, ErrModule
	}
	slices.Sort(root)
	return root, nil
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
