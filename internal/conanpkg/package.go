// SPDX-License-Identifier: BUSL-1.1

// Package conanpkg reads Conan 2 recipe and package revisions: references,
// revisions, file names, the conanmanifest.txt that fixes a revision, and
// bounded inspection of the .tgz archives a client uploads. It never runs a
// recipe; archive members are checked as inert files.
package conanpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const (
	MaxArchiveBytes  int64 = 512 << 20
	MaxTextBytes     int64 = 1 << 20
	maxExpandedBytes int64 = 2 << 30
	maxMembers             = 50000

	ManifestFile   = "conanmanifest.txt"
	RecipeFile     = "conanfile.py"
	InfoFile       = "conaninfo.txt"
	ExportArchive  = "conan_export.tgz"
	SourcesArchive = "conan_sources.tgz"
	PackageArchive = "conan_package.tgz"

	// sourcePrefix marks exported sources in a recipe manifest.
	sourcePrefix = "export_source/"
	// Directory holds every stored file: conan/NAME/VERSION/USER/CHANNEL/RREV/...
	Directory = "conan/"
)

var ErrPackage = errors.New("invalid or unsupported conan revision")

var (
	namePattern     = regexp.MustCompile(`^[a-z0-9_][a-z0-9_+.-]{1,100}$`)
	versionPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,100}$`)
	userPattern     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.-]{1,50}$`)
	revisionPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	packagePattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	md5Pattern      = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// RecipeFiles and PackageFiles are the files a revision's manifest binds.
// Other compressions are not accepted. A revision may also hold metadata
// files (MetadataPrefix), which Conan uploads outside the manifest.
var (
	RecipeFiles  = []string{RecipeFile, ManifestFile, ExportArchive, SourcesArchive}
	PackageFiles = []string{InfoFile, ManifestFile, PackageArchive}
)

// MetadataPrefix starts the name of a revision's metadata file, such as
// metadata/logs/build.log or the files a signing plugin writes under
// metadata/sign/. Metadata files are inert bytes outside the manifest.
const MetadataPrefix = "metadata/"

// MaxMetadataBytes bounds one metadata file.
const MaxMetadataBytes int64 = 64 << 20

// metadataSegment is one component of a metadata file's path: no leading dot,
// so no hidden, current or parent directory.
var metadataSegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,99}$`)

// IsMetadata reports whether a revision file name is a valid metadata file:
// metadata/ and one to eight safe path components, at most 512 bytes.
func IsMetadata(file string) bool {
	rest, ok := strings.CutPrefix(file, MetadataPrefix)
	if !ok || len(file) > 512 {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) > 8 {
		return false
	}
	for _, part := range parts {
		if !metadataSegment.MatchString(part) {
			return false
		}
	}
	return true
}

// Reference is a recipe reference; an absent user or channel is "_".
type Reference struct{ Name, Version, User, Channel string }

func ParseReference(name, version, user, channel string) (Reference, bool) {
	r := Reference{name, version, user, channel}
	valid := func(s string) bool { return s == "_" || userPattern.MatchString(s) && !strings.HasSuffix(s, ".") }
	return r, namePattern.MatchString(name) && versionPattern.MatchString(version) && !strings.HasSuffix(version, ".") &&
		valid(user) && valid(channel) && (user == "_") == (channel == "_")
}

// ParseReferenceString reads a reference as search results spell it:
// name/version, or name/version@user/channel with _ for an absent pair.
func ParseReferenceString(s string) (Reference, bool) {
	left, right, scoped := strings.Cut(s, "@")
	name, version, ok := strings.Cut(left, "/")
	user, channel := "_", "_"
	if scoped {
		var paired bool
		if user, channel, paired = strings.Cut(right, "/"); !paired {
			return Reference{}, false
		}
	}
	if !ok {
		return Reference{}, false
	}
	return ParseReference(name, version, user, channel)
}

// String is the reference as clients search for it: name/version@user/channel.
func (r Reference) String() string {
	return r.Name + "/" + r.Version + "@" + r.User + "/" + r.Channel
}

// Prefix is the stored path prefix of every revision of the reference.
func (r Reference) Prefix() string {
	return Directory + r.Name + "/" + r.Version + "/" + r.User + "/" + r.Channel + "/"
}

func ValidRevision(s string) bool  { return revisionPattern.MatchString(s) }
func ValidPackageID(s string) bool { return packagePattern.MatchString(s) }

func RecipePath(r Reference, revision, file string) string {
	return r.Prefix() + revision + "/export/" + file
}

func PackagePath(r Reference, revision, packageID, packageRevision, file string) string {
	return r.Prefix() + revision + "/package/" + packageID + "/" + packageRevision + "/" + file
}

// Location is a parsed stored path. PackageID is empty for a recipe file.
type Location struct {
	Reference       Reference
	Revision        string
	PackageID       string
	PackageRevision string
	File            string
}

// ParsePath reverses RecipePath and PackagePath for a canonical stored path.
func ParsePath(p string) (Location, bool) {
	parts := strings.Split(p, "/")
	if len(parts) < 8 || parts[0]+"/" != Directory {
		return Location{}, false
	}
	ref, ok := ParseReference(parts[1], parts[2], parts[3], parts[4])
	l := Location{Reference: ref, Revision: parts[5]}
	switch {
	case len(parts) == 8 && parts[6] == "export":
		l.File = parts[7]
		ok = ok && slices.Contains(RecipeFiles, l.File)
	case len(parts) > 8 && parts[6] == "export":
		l.File = strings.Join(parts[7:], "/")
		ok = ok && IsMetadata(l.File)
	case len(parts) == 10 && parts[6] == "package":
		l.PackageID, l.PackageRevision, l.File = parts[7], parts[8], parts[9]
		ok = ok && ValidPackageID(l.PackageID) && ValidRevision(l.PackageRevision) && slices.Contains(PackageFiles, l.File)
	case len(parts) > 10 && parts[6] == "package":
		l.PackageID, l.PackageRevision, l.File = parts[7], parts[8], strings.Join(parts[9:], "/")
		ok = ok && ValidPackageID(l.PackageID) && ValidRevision(l.PackageRevision) && IsMetadata(l.File)
	default:
		return Location{}, false
	}
	return l, ok && ValidRevision(l.Revision)
}

// Manifest is a parsed conanmanifest.txt: a timestamp and the MD5 of every
// file of the revision, keyed by its path in the revision.
type Manifest struct {
	Time  int64
	Files map[string]string
}

// ParseManifest accepts only the canonical form a client writes: a decimal
// timestamp line, then sorted "path: md5" lines, each newline-terminated.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) < 2 || int64(len(data)) > MaxTextBytes || !utf8.Valid(data) || data[len(data)-1] != '\n' {
		return Manifest{}, ErrPackage
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	when, err := strconv.ParseInt(lines[0], 10, 64)
	if err != nil || when < 0 || strconv.FormatInt(when, 10) != lines[0] || len(lines)-1 > maxMembers {
		return Manifest{}, ErrPackage
	}
	m := Manifest{Time: when, Files: map[string]string{}}
	previous := ""
	for _, line := range lines[1:] {
		cut := strings.LastIndex(line, ": ")
		if cut < 1 {
			return Manifest{}, ErrPackage
		}
		name, sum := line[:cut], line[cut+2:]
		if !memberName(name) || !md5Pattern.MatchString(sum) || previous != "" && name <= previous {
			return Manifest{}, ErrPackage
		}
		m.Files[name], previous = sum, name
	}
	return m, nil
}

// Revision is the revision a client derives from the manifest: the MD5 of its
// sorted "path: md5" lines without the timestamp.
func (m Manifest) Revision() string {
	var summary strings.Builder
	for _, name := range slices.Sorted(maps.Keys(m.Files)) {
		summary.WriteString(name + ": " + m.Files[name] + "\n")
	}
	return sum([]byte(summary.String()))
}

func sum(data []byte) string {
	h := crypt.CompatibilityHash("md5")
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// TextSum is the manifest MD5 of a file uploaded beside the archives.
func TextSum(data []byte) string { return sum(data) }

func memberName(name string) bool {
	return name != "" && len(name) <= 1024 && utf8.ValidString(name) && path.Clean(name) == name && !path.IsAbs(name) &&
		name != "." && name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\\x00\r\n")
}

// Archive is an inspected .tgz: the MD5 of every regular file, and of every
// symlink's target as Conan records it, keyed by member name.
type Archive struct {
	Files    map[string]string
	Symlinks map[string]string
}

// InspectArchive reads a gzip-compressed tar within bounds. Members must be
// directories, regular files or symlinks with contained relative targets.
func InspectArchive(ctx context.Context, archive io.Reader, size int64) (Archive, error) {
	if size < 20 || size > MaxArchiveBytes {
		return Archive{}, ErrPackage
	}
	z, err := gzip.NewReader(io.LimitReader(archive, size))
	if err != nil {
		return Archive{}, ErrPackage
	}
	expanded := &boundedReader{reader: z, limit: maxExpandedBytes}
	reader := tar.NewReader(expanded)
	out := Archive{Files: map[string]string{}, Symlinks: map[string]string{}}
	for members := 0; ; members++ {
		if err := ctx.Err(); err != nil {
			return Archive{}, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || members >= maxMembers {
			return Archive{}, ErrPackage
		}
		name := strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/")
		if name == "" || name == "." && header.Typeflag == tar.TypeDir {
			continue
		}
		_, file := out.Files[name]
		_, link := out.Symlinks[name]
		if !memberName(name) || file || link {
			return Archive{}, ErrPackage
		}
		switch header.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			h := crypt.CompatibilityHash("md5")
			if _, err := io.Copy(h, reader); err != nil {
				return Archive{}, ErrPackage
			}
			out.Files[name] = hex.EncodeToString(h.Sum(nil))
		case tar.TypeSymlink:
			target := header.Linkname
			resolved := path.Clean(path.Join(path.Dir(name), target))
			if target == "" || len(target) > 1024 || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00\r\n") ||
				resolved == ".." || strings.HasPrefix(resolved, "../") {
				return Archive{}, ErrPackage
			}
			out.Symlinks[name] = sum([]byte(target))
		default:
			return Archive{}, ErrPackage
		}
	}
	if _, err := io.Copy(io.Discard, expanded); err != nil {
		return Archive{}, ErrPackage
	}
	if z.Close() != nil {
		return Archive{}, ErrPackage
	}
	return out, nil
}

// matches reports whether an archive holds exactly the expected files. A
// symlink must be listed with its target's MD5, except a symlinked folder,
// which Conan leaves out of the manifest.
func (a Archive) matches(expected map[string]string) bool {
	seen := 0
	for name, want := range expected {
		if got, ok := a.Files[name]; ok && got == want {
			seen++
			continue
		}
		if got, ok := a.Symlinks[name]; ok && got == want {
			seen++
			continue
		}
		return false
	}
	return seen == len(a.Files)+countListed(a.Symlinks, expected)
}

func countListed(links, expected map[string]string) int {
	n := 0
	for name := range links {
		if _, ok := expected[name]; ok {
			n++
		}
	}
	return n
}

// VerifyRecipe binds a recipe revision to its bytes: the manifest derives the
// revision, conanfile.py carries its listed MD5, and the export and sources
// archives (nil when absent) hold exactly the other listed files.
func VerifyRecipe(revision string, m Manifest, conanfile []byte, export, sources *Archive) error {
	if m.Revision() != revision || m.Files[RecipeFile] != sum(conanfile) {
		return ErrPackage
	}
	exported, exportedSources := map[string]string{}, map[string]string{}
	for name, md5 := range m.Files {
		switch {
		case name == RecipeFile:
		case strings.HasPrefix(name, sourcePrefix):
			exportedSources[strings.TrimPrefix(name, sourcePrefix)] = md5
		default:
			exported[name] = md5
		}
	}
	if !archiveHolds(export, exported) || !archiveHolds(sources, exportedSources) {
		return ErrPackage
	}
	return nil
}

// VerifyPackage binds a package revision to its bytes the same way, with
// conaninfo.txt beside the package archive, which Conan always uploads.
func VerifyPackage(revision string, m Manifest, info []byte, archive *Archive) error {
	if m.Revision() != revision || m.Files[InfoFile] != sum(info) || archive == nil {
		return ErrPackage
	}
	files := maps.Clone(m.Files)
	delete(files, InfoFile)
	if !archive.matches(files) {
		return ErrPackage
	}
	return nil
}

func archiveHolds(a *Archive, expected map[string]string) bool {
	if a == nil {
		return len(expected) == 0
	}
	return len(expected) > 0 && a.matches(expected)
}

// ValidText accepts a bounded UTF-8 conanfile.py or conaninfo.txt; neither is
// ever run or interpreted by the server.
func ValidText(data []byte) bool {
	return int64(len(data)) <= MaxTextBytes && utf8.Valid(data) && !bytes.Contains(data, []byte{0})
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
		return n, ErrPackage
	}
	return n, err
}
