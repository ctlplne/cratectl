// SPDX-License-Identifier: BUSL-1.1
package galaxy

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

// RoleDirectory is where hosted role archives are stored, one per version:
// roles/NAMESPACE/NAME/VERSION.tar.gz.
const RoleDirectory = "roles/"

const maxRoleMeta = 1 << 20

var roleName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidRoleName reports a role name: lowercase letters, digits, underscores
// and dashes, as Galaxy role names are written.
func ValidRoleName(name string) bool { return roleName.MatchString(name) }

// RolePath is where a role version is stored.
func RolePath(namespace, name, version string) string {
	return RoleDirectory + namespace + "/" + name + "/" + version + ".tar.gz"
}

// ParseRolePath reads a role archive path.
func ParseRolePath(p string) (string, string, string, bool) {
	rest, ok := strings.CutPrefix(p, RoleDirectory)
	parts := strings.Split(rest, "/")
	if !ok || len(parts) != 3 {
		return "", "", "", false
	}
	version, ok := strings.CutSuffix(parts[2], ".tar.gz")
	namespace, name := parts[0], parts[1]
	return namespace, name, version, ok && ValidName(namespace) && ValidRoleName(name) && ValidVersion(version) && RolePath(namespace, name, version) == p
}

// ErrRole reports an archive that is not an installable role.
var ErrRole = errors.New("invalid Ansible role archive")

// InspectRole checks a role archive within bounds without extracting it: a
// gzip tar of regular files, directories and relative symbolic links that
// stay inside the role, with clean, relative, distinct names, holding a
// regular meta/main.yml (or main.yaml) either at its root or under its single
// top-level directory, as ansible-galaxy role install expects.
func InspectRole(ctx context.Context, archive io.Reader, size int64) error {
	if size < 32 || size > MaxArchiveBytes {
		return ErrRole
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return ErrRole
	}
	reader := tar.NewReader(&boundedReader{reader: z, limit: maxExpandedBytes})
	seen := map[string]bool{}
	tops := map[string]bool{}
	var rootMeta, nestedMeta string
	var links []string
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || count >= maxMembers {
			return ErrRole
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
		if name == "" || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		if !memberName(name) || seen[name] || header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeSymlink {
			return ErrRole
		}
		seen[name] = true
		top, _, _ := strings.Cut(name, "/")
		tops[top] = true
		if header.Typeflag == tar.TypeSymlink {
			target := path.Join(path.Dir(name), header.Linkname)
			if header.Linkname == "" || len(header.Linkname) > 1024 || path.IsAbs(header.Linkname) || target == "." || target == ".." || strings.HasPrefix(target, "../") {
				return ErrRole
			}
			links = append(links, target)
			continue
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if n, err := io.Copy(io.Discard, reader); err != nil || n != header.Size {
			return ErrRole
		}
		switch rest, nested := strings.CutPrefix(name, top+"/"); {
		case name == "meta/main.yml" || name == "meta/main.yaml":
			rootMeta = name
		case nested && (rest == "meta/main.yml" || rest == "meta/main.yaml"):
			nestedMeta = name
		default:
			continue
		}
		if header.Size > maxRoleMeta {
			return ErrRole
		}
	}
	if z.Close() != nil || rootMeta == "" && (nestedMeta == "" || len(tops) != 1) {
		return ErrRole
	}
	// Under a top-level directory, a link must stay inside it: the client
	// installs that directory's contents as the role.
	if rootMeta == "" {
		for _, target := range links {
			if top, _, _ := strings.Cut(nestedMeta, "/"); !strings.HasPrefix(target, top+"/") {
				return ErrRole
			}
		}
	}
	return nil
}
