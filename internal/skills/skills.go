// SPDX-License-Identifier: BUSL-1.1

// Package skills validates agent skill packages (ADR 0158). A skill is a
// folder whose SKILL.md opens with YAML frontmatter. cratectl stores each
// published version as one deterministic ZIP of the folder's files, and it
// never executes anything a skill contains.
package skills

import (
	"archive/zip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

const (
	// Manifest is the file every skill carries at its root.
	Manifest        = "SKILL.md"
	MaxFiles        = 1000
	MaxFileBytes    = 20 << 20
	MaxPackageBytes = 50 << 20
	// MaxManifestBytes bounds SKILL.md, which is parsed.
	MaxManifestBytes = 5 << 20
	maxFrontmatter   = 256 << 10
	maxPathBytes     = 512
	maxFieldBytes    = 4096
)

var (
	ErrInvalid = errors.New("invalid skill package")
	slugRE     = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	// zipTime is every entry's modification time, so equal files make
	// equal archives.
	zipTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
)

// ValidSlug accepts a ClawHub slug: lowercase letters and digits joined by
// single hyphens.
func ValidSlug(s string) bool { return len(s) <= 128 && slugRE.MatchString(s) }

// ValidVersion accepts a strict semantic version in its canonical form.
func ValidVersion(v string) bool {
	parsed, err := semver.StrictNewVersion(v)
	return err == nil && len(v) <= 128 && parsed.String() == v
}

// PackagePath is where a version's ZIP is stored: SLUG/VERSION/SLUG-VERSION.zip.
func PackagePath(slug, version string) string {
	return slug + "/" + version + "/" + slug + "-" + version + ".zip"
}

// ParsePackagePath splits SLUG/VERSION/SLUG-VERSION.zip.
func ParsePackagePath(p string) (slug, version string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 3 || !ValidSlug(parts[0]) || !ValidVersion(parts[1]) || parts[2] != parts[0]+"-"+parts[1]+".zip" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// ValidFilePath accepts a clean relative path of printable UTF-8. Paths under
// .clawhub/ are refused: the client keeps its install records there.
func ValidFilePath(p string) bool {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	for _, r := range p {
		if r == '\\' || !unicode.IsPrint(r) && r != ' ' {
			return false
		}
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	lower := strings.ToLower(p)
	return !strings.HasPrefix(lower, ".clawhub/") && !strings.HasPrefix(lower, ".clawdhub/")
}

// IsManifest reports whether a path names the root SKILL.md; the client also
// accepts lowercase spellings.
func IsManifest(p string) bool {
	lower := strings.ToLower(p)
	return lower == "skill.md" || lower == "skills.md"
}

// File is one file of a skill version.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// ValidateFiles checks a version's file list: bounded, unique paths, one
// root SKILL.md, and lowercase SHA-256 digests.
func ValidateFiles(files []File) error {
	if len(files) == 0 || len(files) > MaxFiles {
		return fmt.Errorf("%w: a skill holds 1 to %d files", ErrInvalid, MaxFiles)
	}
	seen, manifests := map[string]bool{}, 0
	var total int64
	for _, f := range files {
		folded := strings.ToLower(f.Path)
		if !ValidFilePath(f.Path) || seen[folded] || f.Size < 0 || f.Size > MaxFileBytes || !ValidDigest(f.SHA256) {
			return fmt.Errorf("%w: %q needs a unique clean path, a size of at most %d bytes and a SHA-256", ErrInvalid, f.Path, MaxFileBytes)
		}
		seen[folded] = true
		if IsManifest(f.Path) {
			manifests++
			if f.Size > MaxManifestBytes {
				return fmt.Errorf("%w: SKILL.md exceeds %d bytes", ErrInvalid, MaxManifestBytes)
			}
		}
		total += f.Size
	}
	if manifests != 1 {
		return fmt.Errorf("%w: a skill needs exactly one SKILL.md at its root", ErrInvalid)
	}
	if total > MaxPackageBytes {
		return fmt.Errorf("%w: a skill's files exceed %d bytes", ErrInvalid, MaxPackageBytes)
	}
	return nil
}

// ValidDigest accepts a lowercase hexadecimal SHA-256.
func ValidDigest(d string) bool {
	if len(d) != 64 {
		return false
	}
	_, err := hex.DecodeString(d)
	return err == nil && strings.ToLower(d) == d
}

// Fingerprint is ClawHub's identity of a skill's files: the SHA-256 of
// "path:sha256" lines joined by newlines, in the order JavaScript's
// localeCompare gives the paths.
func Fingerprint(files []File) string {
	sorted := append([]File(nil), files...)
	c := collate.New(language.Und)
	sort.SliceStable(sorted, func(a, b int) bool { return c.CompareString(sorted[a].Path, sorted[b].Path) < 0 })
	lines := make([]string, len(sorted))
	for i, f := range sorted {
		lines[i] = f.Path + ":" + f.SHA256
	}
	return crypt.Digest([]byte(strings.Join(lines, "\n")))
}

// Frontmatter is the metadata SKILL.md declares.
type Frontmatter struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Version     string `json:"version,omitempty"`
	License     string `json:"license,omitempty"`
}

// ParseManifest reads SKILL.md's YAML frontmatter: the block between a first
// line of "---" and the next line of "---". A SKILL.md without frontmatter
// declares nothing. The YAML is decoded as data only.
func ParseManifest(data []byte) (Frontmatter, error) {
	var out Frontmatter
	if len(data) > MaxManifestBytes || !utf8.Valid(data) {
		return out, fmt.Errorf("%w: SKILL.md must be UTF-8 of at most %d bytes", ErrInvalid, MaxManifestBytes)
	}
	text := strings.ReplaceAll(strings.TrimPrefix(string(data), "\xef\xbb\xbf"), "\r\n", "\n")
	rest, found := strings.CutPrefix(text, "---\n")
	if !found {
		return out, nil
	}
	block, _, closed := strings.Cut(rest, "\n---")
	if !closed && strings.HasPrefix(rest, "---") {
		block, closed = "", true
	}
	if !closed || len(block) > maxFrontmatter {
		return out, fmt.Errorf("%w: SKILL.md frontmatter must close with --- within %d bytes", ErrInvalid, maxFrontmatter)
	}
	var fields map[string]any
	if err := yaml.Unmarshal([]byte(block), &fields); err != nil {
		return out, fmt.Errorf("%w: SKILL.md frontmatter is not YAML: %v", ErrInvalid, err)
	}
	get := func(key string) string {
		v, ok := fields[key]
		if !ok || v == nil {
			return ""
		}
		s, ok := v.(string)
		if !ok {
			s = fmt.Sprint(v)
		}
		s = strings.TrimSpace(s)
		if len(s) > maxFieldBytes {
			s = s[:maxFieldBytes]
			for !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		}
		return s
	}
	out.Name, out.Description, out.Version, out.License = get("name"), get("description"), get("version"), get("license")
	return out, nil
}

// WriteZip writes the files in byte order of their paths as a deterministic
// ZIP: one fixed time, regular-file modes and deflate, so equal files make
// equal archives. Each file's bytes are checked against its size and
// SHA-256 as they are copied.
func WriteZip(w io.Writer, files []File, open func(File) (io.ReadCloser, error)) error {
	if err := ValidateFiles(files); err != nil {
		return err
	}
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(a, b int) bool { return sorted[a].Path < sorted[b].Path })
	z := zip.NewWriter(w)
	for _, f := range sorted {
		h := &zip.FileHeader{Name: f.Path, Method: zip.Deflate, Modified: zipTime}
		h.SetMode(0o644)
		out, err := z.CreateHeader(h)
		if err != nil {
			return err
		}
		in, err := open(f)
		if err != nil {
			return err
		}
		sum := crypt.SHA256()
		n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(in, f.Size+1))
		in.Close()
		if err != nil {
			return err
		}
		if n != f.Size || hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
			return fmt.Errorf("%w: %s does not match its size and SHA-256", ErrInvalid, f.Path)
		}
	}
	return z.Close()
}

// entry hashes one ZIP member while Inspect decompresses it.
type entry struct {
	path     string
	size     int64
	sum      hash.Hash
	manifest []byte
	keep     bool
}

func (e *entry) Write(p []byte) (int, error) {
	e.size += int64(len(p))
	e.sum.Write(p)
	if e.keep {
		if int64(len(e.manifest)+len(p)) > MaxManifestBytes {
			return 0, fmt.Errorf("%w: SKILL.md exceeds %d bytes", ErrInvalid, MaxManifestBytes)
		}
		e.manifest = append(e.manifest, p...)
	}
	return len(p), nil
}

// Inspect validates a skill ZIP without extracting it and returns its files
// with their sizes and SHA-256 digests, and SKILL.md's frontmatter.
func Inspect(ctx context.Context, r io.ReaderAt, size int64) ([]File, Frontmatter, error) {
	var front Frontmatter
	if size < 1 || size > MaxPackageBytes {
		return nil, front, fmt.Errorf("%w: a skill archive holds 1 to %d bytes", ErrInvalid, MaxPackageBytes)
	}
	entries := []*entry{}
	limits := ziparchive.Limits{CompressedBytes: MaxPackageBytes, ExpandedBytes: MaxPackageBytes, DirectoryBytes: 1 << 20, Files: MaxFiles * 2}
	_, err := ziparchive.Inspect(ctx, r, size, limits, func(name string, directory bool, expanded int64) (io.Writer, error) {
		if directory {
			return nil, nil
		}
		if !ValidFilePath(name) || expanded > MaxFileBytes {
			return nil, fmt.Errorf("%w: archive member %q", ErrInvalid, name)
		}
		e := &entry{path: name, sum: crypt.SHA256(), keep: IsManifest(name)}
		entries = append(entries, e)
		return e, nil
	})
	if err != nil {
		return nil, front, errors.Join(ErrInvalid, err)
	}
	files := make([]File, len(entries))
	var manifest []byte
	for i, e := range entries {
		files[i] = File{Path: e.path, Size: e.size, SHA256: hex.EncodeToString(e.sum.Sum(nil))}
		if e.keep {
			manifest = e.manifest
		}
	}
	if err := ValidateFiles(files); err != nil {
		return nil, front, err
	}
	front, err = ParseManifest(manifest)
	return files, front, err
}

// RegistryMetaFile is the metadata file a registry such as clawhub.ai adds
// to each version it serves: owner, slug, version and publication time.
const RegistryMetaFile = "_meta.json"

const maxRegistryMetaBytes = 4 << 10

// boundedCapture keeps at most limit bytes and reports overflow.
type boundedCapture struct {
	data     []byte
	limit    int
	overflow bool
}

func (b *boundedCapture) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > b.limit {
		b.overflow = true
		return 0, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalid, RegistryMetaFile, b.limit)
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// RegistryMeta reads a skill ZIP's registry metadata file, when it has one,
// and returns the slug and version it names. The file must be a small JSON
// object; nothing else of it is used.
func RegistryMeta(ctx context.Context, r io.ReaderAt, size int64) (slug, version string, found bool, err error) {
	if size < 1 || size > MaxPackageBytes {
		return "", "", false, fmt.Errorf("%w: a skill archive holds 1 to %d bytes", ErrInvalid, MaxPackageBytes)
	}
	capture := &boundedCapture{limit: maxRegistryMetaBytes}
	limits := ziparchive.Limits{CompressedBytes: MaxPackageBytes, ExpandedBytes: MaxPackageBytes, DirectoryBytes: 1 << 20, Files: MaxFiles * 2}
	_, err = ziparchive.Inspect(ctx, r, size, limits, func(name string, directory bool, expanded int64) (io.Writer, error) {
		if directory || name != RegistryMetaFile {
			return io.Discard, nil
		}
		if found {
			return nil, fmt.Errorf("%w: repeated %s", ErrInvalid, RegistryMetaFile)
		}
		found = true
		return capture, nil
	})
	if err != nil || !found {
		return "", "", false, err
	}
	var meta struct {
		Slug    string `json:"slug"`
		Version string `json:"version"`
	}
	if json.Unmarshal(capture.data, &meta) != nil || !ValidSlug(meta.Slug) || !ValidVersion(meta.Version) {
		return "", "", true, fmt.Errorf("%w: %s names no valid slug and version", ErrInvalid, RegistryMetaFile)
	}
	return meta.Slug, meta.Version, true, nil
}
