// SPDX-License-Identifier: BUSL-1.1

// Package swiftpkg reads Swift package registry releases: identities, source
// archives and the manifest text they carry. It never evaluates a manifest,
// builds a target or runs a plugin; manifests are served as inert text.
package swiftpkg

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Masterminds/semver/v3"
)

const MaxArchiveBytes int64 = 64 << 20
const maxExpandedBytes int64 = 256 << 20
const maxMembers = 20000
const MaxManifestBytes = 256 << 10
const maxManifestTotal = 1 << 20
const maxManifests = 16
const MaxMetadataBytes = 64 << 10

// ArchiveDirectory holds every published source archive, keyed by the
// lowercase identity so case variants of one package share one coordinate.
const ArchiveDirectory = "packages/"

var ErrPackage = errors.New("invalid or unsupported Swift package release")

// SignatureFormat is the release signature format Swift package registries
// define (SE-0391): a detached CMS signature of the signed bytes.
const SignatureFormat = "cms-1.0.0"

// maxSignatureBytes bounds one decoded manifest signature.
const maxSignatureBytes = 64 << 10

const manifestSignaturePrefix = "// signature: "

// ManifestSignature splits a signed manifest. SwiftPM signs a manifest's
// bytes and then appends a final line "// signature: FORMAT;BASE64", so the
// signed bytes are everything before that line's newline. found is false
// when the last line is not a signature; a signature line that does not
// decode is ErrPackage.
func ManifestSignature(content string) (signed, format string, signature []byte, found bool, err error) {
	newline := strings.LastIndexByte(content, '\n')
	if !strings.HasPrefix(content[newline+1:], manifestSignaturePrefix) {
		return "", "", nil, false, nil
	}
	format, encoded, split := strings.Cut(content[newline+1+len(manifestSignaturePrefix):], ";")
	if newline < 0 || !split || format == "" || len(encoded) > base64.StdEncoding.EncodedLen(maxSignatureBytes) {
		return "", "", nil, true, ErrPackage
	}
	signature, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(signature) == 0 {
		return "", "", nil, true, ErrPackage
	}
	return content[:newline], format, signature, true, nil
}

var scopePattern = regexp.MustCompile(`^[A-Za-z0-9](?:-?[A-Za-z0-9])*$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[-_]?[A-Za-z0-9])*$`)
var toolsVersion = regexp.MustCompile(`^(?i)//\s*swift-tools-version\s*:\s*([0-9]+(?:\.[0-9]+){0,2})(?:\s*;.*)?\s*$`)
var swiftVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,2}$`)

// Identity is a registry package identifier. Scope and name compare without
// regard to case; Key is the canonical lowercase form.
type Identity struct {
	Scope, Name string
}

func ParseIdentity(scope, name string) (Identity, bool) {
	if len(scope) > 39 || len(name) > 100 || !scopePattern.MatchString(scope) || !namePattern.MatchString(name) {
		return Identity{}, false
	}
	return Identity{Scope: scope, Name: name}, true
}

func (i Identity) String() string { return i.Scope + "." + i.Name }
func (i Identity) Key() string    { return strings.ToLower(i.Scope) + "/" + strings.ToLower(i.Name) }

func ValidVersion(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	_, err := semver.StrictNewVersion(value)
	return err == nil
}

// ArchivePath is the stored coordinate of one release's source archive.
func ArchivePath(id Identity, version string) string {
	return ArchiveDirectory + id.Key() + "/" + version + ".zip"
}

// ParseArchivePath recovers the canonical (lowercase) identity and version.
func ParseArchivePath(value string) (Identity, string, bool) {
	rest, ok := strings.CutPrefix(value, ArchiveDirectory)
	rest, zipped := strings.CutSuffix(rest, ".zip")
	parts := strings.Split(rest, "/")
	if !ok || !zipped || len(parts) != 3 || parts[0] != strings.ToLower(parts[0]) || parts[1] != strings.ToLower(parts[1]) {
		return Identity{}, "", false
	}
	id, valid := ParseIdentity(parts[0], parts[1])
	return id, parts[2], valid && ValidVersion(parts[2])
}

// Manifest is one Package.swift or Package@swift-VERSION.swift at the package
// root. SwiftVersion is empty for the primary manifest.
type Manifest struct {
	SwiftVersion string `json:"swift_version,omitempty"`
	ToolsVersion string `json:"tools_version"`
	Content      string `json:"content"`
}

func (m Manifest) File() string {
	if m.SwiftVersion == "" {
		return "Package.swift"
	}
	return "Package@swift-" + m.SwiftVersion + ".swift"
}

type Organization struct {
	Name        string `json:"name"`
	Email       string `json:"email,omitempty"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
}

type Author struct {
	Name         string        `json:"name"`
	Email        string        `json:"email,omitempty"`
	Description  string        `json:"description,omitempty"`
	Organization *Organization `json:"organization,omitempty"`
	URL          string        `json:"url,omitempty"`
}

// Metadata is the bounded subset of publisher release metadata the registry
// keeps. Unknown fields are dropped when the publisher document is decoded.
type Metadata struct {
	Author                  *Author  `json:"author,omitempty"`
	Description             string   `json:"description,omitempty"`
	LicenseURL              string   `json:"licenseURL,omitempty"`
	ReadmeURL               string   `json:"readmeURL,omitempty"`
	RepositoryURLs          []string `json:"repositoryURLs,omitempty"`
	OriginalPublicationTime string   `json:"originalPublicationTime,omitempty"`
}

func boundedText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\t'
	})
}

func boundedLine(value string, limit int) bool {
	return boundedText(value, limit) && !strings.ContainsAny(value, "\n\t")
}

func validLink(value string, schemes ...string) bool {
	if value == "" {
		return true
	}
	u, err := url.Parse(value)
	return boundedLine(value, 2048) && err == nil && slices.Contains(schemes, u.Scheme) && u.Host != "" && u.User == nil
}

func (o *Organization) valid() bool {
	return o == nil || boundedLine(o.Name, 256) && o.Name != "" && boundedLine(o.Email, 256) && boundedText(o.Description, 4096) && validLink(o.URL, "https", "http")
}

func (m Metadata) Valid() bool {
	if a := m.Author; a != nil && (a.Name == "" || !boundedLine(a.Name, 256) || !boundedLine(a.Email, 256) || !boundedText(a.Description, 4096) ||
		!a.Organization.valid() || !validLink(a.URL, "https", "http")) {
		return false
	}
	if m.OriginalPublicationTime != "" {
		if _, err := time.Parse(time.RFC3339Nano, m.OriginalPublicationTime); err != nil {
			return false
		}
	}
	if !boundedText(m.Description, 8192) || !validLink(m.LicenseURL, "https", "http") || !validLink(m.ReadmeURL, "https", "http") || len(m.RepositoryURLs) > 16 {
		return false
	}
	for _, repository := range m.RepositoryURLs {
		if repository == "" || !boundedLine(repository, 2048) || strings.ContainsAny(repository, " @") && !strings.HasPrefix(repository, "git@") {
			return false
		}
	}
	return true
}

// ParseMetadata decodes the optional publisher metadata part.
func ParseMetadata(data []byte) (Metadata, error) {
	var m Metadata
	if len(data) > MaxMetadataBytes || !utf8.Valid(data) || json.Unmarshal(data, &m) != nil || !m.Valid() {
		return Metadata{}, ErrPackage
	}
	return m, nil
}

type cancellationReader struct {
	ctx context.Context
	r   io.Reader
}

func (r cancellationReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(data)
}

// Inspect reads a source archive with one root directory whose Package.swift
// declares a tools version. It refuses links, encrypted or unusual members,
// escaping or case-colliding names, file parents and expansion past the
// bound, and reads every member so stored CRCs are checked.
func Inspect(ctx context.Context, source io.ReaderAt, size int64) ([]Manifest, error) {
	if source == nil || size < 22 || size > MaxArchiveBytes {
		return nil, ErrPackage
	}
	reader, err := zip.NewReader(source, size)
	if err != nil || len(reader.File) == 0 || len(reader.File) > maxMembers || len(reader.Comment) > 4096 {
		return nil, ErrPackage
	}
	root := ""
	seen, files := map[string]bool{}, map[string]bool{}
	var expanded int64
	var manifests []Manifest
	total := 0
	for _, member := range reader.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := member.Name
		directory := strings.HasSuffix(name, "/")
		clean := strings.TrimSuffix(name, "/")
		mode := member.Mode()
		if clean == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\\\x00") || path.Clean(clean) != clean || strings.HasPrefix(clean, "/") ||
			clean == ".." || strings.HasPrefix(clean, "../") || member.Flags&0x1 != 0 ||
			(member.Method != zip.Store && member.Method != zip.Deflate) || mode.Type() != 0 && !(directory && mode.IsDir()) {
			return nil, ErrPackage
		}
		top, rest, nested := strings.Cut(clean, "/")
		if root == "" {
			root = top
		}
		if top != root || (!nested && !directory) {
			return nil, ErrPackage
		}
		key := strings.ToLower(clean)
		if seen[key] {
			return nil, ErrPackage
		}
		seen[key] = true
		for parent := path.Dir(key); parent != "."; parent = path.Dir(parent) {
			if files[parent] {
				return nil, ErrPackage
			}
		}
		if directory {
			continue
		}
		files[key] = true
		if member.UncompressedSize64 > uint64(maxExpandedBytes) || expanded+int64(member.UncompressedSize64) > maxExpandedBytes {
			return nil, ErrPackage
		}
		body, err := member.Open()
		if err != nil {
			return nil, ErrPackage
		}
		manifest := rest == "Package.swift" || strings.HasPrefix(rest, "Package@swift-") && strings.HasSuffix(rest, ".swift") && !strings.Contains(rest, "/")
		limit := maxExpandedBytes - expanded
		var content bytes.Buffer
		var sink io.Writer = io.Discard
		if manifest {
			sink, limit = &content, min(limit, MaxManifestBytes)
		}
		read, err := io.Copy(sink, io.LimitReader(cancellationReader{ctx, body}, limit+1))
		body.Close()
		if err != nil || read > limit || uint64(read) != member.UncompressedSize64 {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
			return nil, ErrPackage
		}
		expanded += read
		if !manifest {
			continue
		}
		m := Manifest{Content: content.String()}
		if rest != "Package.swift" {
			m.SwiftVersion = strings.TrimSuffix(strings.TrimPrefix(rest, "Package@swift-"), ".swift")
			if !swiftVersion.MatchString(m.SwiftVersion) {
				return nil, ErrPackage
			}
		}
		first, _, _ := strings.Cut(m.Content, "\n")
		match := toolsVersion.FindStringSubmatch(strings.TrimSuffix(first, "\r"))
		total += len(m.Content)
		if match == nil || !utf8.ValidString(m.Content) || total > maxManifestTotal || len(manifests) == maxManifests {
			return nil, ErrPackage
		}
		m.ToolsVersion = match[1]
		manifests = append(manifests, m)
	}
	slices.SortFunc(manifests, func(a, b Manifest) int { return strings.Compare(a.SwiftVersion, b.SwiftVersion) })
	if len(manifests) == 0 || manifests[0].SwiftVersion != "" {
		return nil, ErrPackage
	}
	return manifests, nil
}
