// SPDX-License-Identifier: BUSL-1.1
// Package ngc reads the model file listings of NVIDIA's NGC API, which NVIDIA
// NIM containers download from, and the stored manifest of one model version.
// Nothing here opens, imports or deserializes a model.
package ngc

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxManifestBytes = 4 << 20
	// MaxPageBytes bounds one upstream listing page, whose signed URLs run to
	// a kilobyte or more each.
	MaxPageBytes = 16 << 20
	MaxFiles     = 5000
	// PageSize and MaxPageSize are the API's default and largest page.
	PageSize     = 100
	MaxPageSize  = 5000
	maxFileBytes = 5 << 40
)

var (
	ErrManifest = errors.New("invalid NGC model manifest")
	segment     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.+-]*$`)
	digest      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Model is one version of a model, published by an organization or one of
// its teams.
type Model struct {
	Org     string `json:"org"`
	Team    string `json:"team,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func validSegment(s string) bool {
	return len(s) <= 255 && segment.MatchString(s) && !strings.Contains(s, "..")
}

func (m Model) Valid() bool {
	return validSegment(m.Org) && (m.Team == "" || validSegment(m.Team)) && validSegment(m.Name) && validSegment(m.Version)
}

// Prefix holds every version and object of the model. The words after each
// name make it unambiguous.
func (m Model) Prefix() string {
	if m.Team == "" {
		return "org/" + m.Org + "/models/" + m.Name + "/"
	}
	return "org/" + m.Org + "/team/" + m.Team + "/models/" + m.Name + "/"
}

// FullName is the name NVIDIA's ngc:// references use.
func (m Model) FullName() string {
	if m.Team == "" {
		return m.Org + "/" + m.Name
	}
	return m.Org + "/" + m.Team + "/" + m.Name
}

func (m Model) versionPath() string          { return m.Prefix() + "versions/" + m.Version + "/" }
func (m Model) ManifestPath() string         { return m.versionPath() + "manifest.json" }
func (m Model) FilePath(file string) string  { return m.versionPath() + "files/" + file }
func (m Model) ObjectPath(sha string) string { return m.Prefix() + "objects/" + sha }
func (m Model) ListingPath(guest bool) string {
	if !guest {
		return "v2/" + m.Prefix() + m.Version + "/files"
	}
	// Public models are listed without a credential under another path.
	if m.Team == "" {
		return "v2/models/org/" + m.Org + "/" + m.Name + "/" + m.Version + "/files"
	}
	return "v2/models/org/" + m.Org + "/team/" + m.Team + "/" + m.Name + "/" + m.Version + "/files"
}

// ParsePath splits org/ORG[/team/TEAM]/models/NAME/REST.
func ParsePath(p string) (Model, string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) < 5 || parts[0] != "org" {
		return Model{}, "", false
	}
	m := Model{Org: parts[1]}
	parts = parts[2:]
	if parts[0] == "team" && len(parts) >= 5 {
		m.Team, parts = parts[1], parts[2:]
		if m.Team == "" {
			return Model{}, "", false
		}
	}
	if parts[0] != "models" {
		return Model{}, "", false
	}
	m.Name = parts[1]
	return m, strings.Join(parts[2:], "/"), true
}

// ParseVersionPath reads a stored manifest's or file's path. File is empty
// for a manifest.
func ParseVersionPath(p string) (m Model, file string, ok bool) {
	m, rest, ok := ParsePath(p)
	rest, versioned := strings.CutPrefix(rest, "versions/")
	version, rest, _ := strings.Cut(rest, "/")
	m.Version = version
	if !ok || !versioned || !m.Valid() {
		return Model{}, "", false
	}
	if rest == "manifest.json" {
		return m, "", true
	}
	file, isFile := strings.CutPrefix(rest, "files/")
	return m, file, isFile && ValidFile(file)
}

// ParseObjectPath reads a hosted object's path.
func ParseObjectPath(p string) (string, bool) {
	m, rest, ok := ParsePath(p)
	m.Version = "0"
	sha, object := strings.CutPrefix(rest, "objects/")
	return sha, ok && object && m.Valid() && digest.MatchString(sha)
}

// ValidFile accepts a clean relative file path.
func ValidFile(p string) bool {
	return p != "" && len(p) <= 1024 && utf8.ValidString(p) && path.Clean(p) == p && p != "." && p != ".." && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "../") &&
		!strings.ContainsAny(p, `\%?#;`) && !strings.ContainsFunc(p, unicode.IsControl)
}

// File is one file of a version. An upstream may give no SHA-256 for a file
// of an older model, and gives no size in its download listing.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// Manifest is the stored form of a version. Remote marks a proxy's copy of
// an upstream listing, whose sizes are unknown.
type Manifest struct {
	Model
	Remote bool   `json:"remote,omitempty"`
	Files  []File `json:"files"`
}

func (m Manifest) Find(file string) (File, bool) {
	i, ok := slices.BinarySearchFunc(m.Files, file, func(f File, p string) int { return strings.Compare(f.Path, p) })
	if !ok {
		return File{}, false
	}
	return m.Files[i], true
}

// Objects lists every distinct object by digest.
func (m Manifest) Objects() map[string]int64 {
	out := map[string]int64{}
	for _, f := range m.Files {
		out[f.SHA256] = f.Size
	}
	return out
}

func (m Manifest) valid() bool {
	if !m.Model.Valid() || len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return false
	}
	names, sizes := map[string]bool{}, map[string]int64{}
	for _, f := range m.Files {
		size, seen := sizes[f.SHA256]
		if !ValidFile(f.Path) || names[f.Path] || f.Size < 0 || f.Size > maxFileBytes || seen && size != f.Size && f.SHA256 != "" ||
			f.SHA256 == "" && !m.Remote || f.SHA256 != "" && !digest.MatchString(f.SHA256) || m.Remote && f.Size != 0 {
			return false
		}
		names[f.Path], sizes[f.SHA256] = true, f.Size
	}
	for name := range names {
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			if names[dir] {
				return false
			}
		}
	}
	return true
}

// Encode returns the one stored form of a manifest.
func Encode(m Manifest) ([]byte, error) {
	slices.SortFunc(m.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	if !m.valid() {
		return nil, ErrManifest
	}
	data, err := json.Marshal(m, json.Deterministic(true))
	if err != nil || len(data) > MaxManifestBytes {
		return nil, ErrManifest
	}
	return data, nil
}

// Decode reads a stored manifest, which must be in the stored form.
func Decode(data []byte) (Manifest, error) {
	var m Manifest
	if len(data) > 2*MaxManifestBytes || json.Unmarshal(data, &m, json.RejectUnknownMembers(true)) != nil || !m.valid() {
		return Manifest{}, ErrManifest
	}
	return m, nil
}

// Commit reads a publisher's file list for one version.
func Commit(raw []byte, model Model) (Manifest, error) {
	var body struct {
		Files []File `json:"files"`
	}
	if len(raw) > MaxManifestBytes || json.Unmarshal(raw, &body, json.RejectUnknownMembers(true)) != nil {
		return Manifest{}, ErrManifest
	}
	m := Manifest{Model: model, Files: body.Files}
	_, err := Encode(m)
	return m, err
}

type Pagination struct {
	Index        int    `json:"index"`
	Size         int    `json:"size"`
	TotalResults int    `json:"totalResults"`
	TotalPages   int    `json:"totalPages"`
	NextPage     string `json:"nextPage,omitempty"`
}

type Status struct {
	Code        string `json:"statusCode"`
	Description string `json:"statusDescription,omitempty"`
}

// Listing is the API's download listing: parallel arrays of signed URLs,
// paths and Base64 SHA-256 digests, null where the API has none.
type Listing struct {
	URLs       []string   `json:"urls"`
	Paths      []string   `json:"filepath"`
	SHA256     []*string  `json:"sha256_base64"`
	Pagination Pagination `json:"paginationInfo"`
	Status     Status     `json:"requestStatus"`
}

// ParseListing reads one page. An absent or short checksum array counts as
// null checksums; a malformed checksum is an error, never an absent one.
func ParseListing(raw []byte) (Listing, []File, error) {
	var l Listing
	if len(raw) > MaxPageBytes || json.Unmarshal(raw, &l) != nil || len(l.URLs) != len(l.Paths) || len(l.Paths) > MaxPageSize ||
		len(l.SHA256) != 0 && len(l.SHA256) != len(l.Paths) || l.Pagination.TotalResults < 0 || l.Pagination.TotalResults > MaxFiles ||
		l.Status.Code != "SUCCESS" {
		return Listing{}, nil, ErrManifest
	}
	files := make([]File, len(l.Paths))
	for i, p := range l.Paths {
		files[i].Path = p
		if !ValidFile(p) {
			return Listing{}, nil, ErrManifest
		}
		if len(l.SHA256) == 0 || l.SHA256[i] == nil || *l.SHA256[i] == "" {
			continue
		}
		sum, err := base64.StdEncoding.Strict().DecodeString(*l.SHA256[i])
		if err != nil || len(sum) != 32 {
			return Listing{}, nil, ErrManifest
		}
		files[i].SHA256 = hex.EncodeToString(sum)
	}
	return l, files, nil
}

// Checksum is a hexadecimal SHA-256 as the API writes it, or nil.
func Checksum(sha string) *string {
	sum, err := hex.DecodeString(sha)
	if err != nil || len(sum) != 32 {
		return nil
	}
	out := base64.StdEncoding.EncodeToString(sum)
	return &out
}
