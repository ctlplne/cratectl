// SPDX-License-Identifier: BUSL-1.1
// Package mlrepo reads the manifests of a FrogML-compatible machine learning
// repository. A manifest names the files of one model or dataset version by
// SHA-256. Nothing here opens, imports or deserializes a model.
package mlrepo

import (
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
	MaxManifestBytes = 2 << 20
	MaxFiles         = 5000
	maxFileBytes     = 5 << 40
	maxProperties    = 256
)

var (
	ErrManifest = errors.New("invalid machine learning manifest")
	segment     = regexp.MustCompile(`^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*$`)
	digest      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	created     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,18}Z?$`)
)

// reserved words separate a version from uploads, stored objects and the
// kinds of its files, so they name neither an entity nor a version.
var reserved = map[string]bool{"tmp": true, "objects": true, "files": true, "dependencies": true, "code": true, "start-transaction": true}

// Kinds maps an entity type to its folder.
var Kinds = map[string]string{"model": "models", "dataset": "datasets"}

func KindOf(folder string) (string, bool) {
	for kind, f := range Kinds {
		if f == folder {
			return kind, true
		}
	}
	return "", false
}

func validSegment(s string) bool { return len(s) <= 60 && segment.MatchString(s) && !reserved[s] }

// ValidName accepts NAME or NAMESPACE/NAME.
func ValidName(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) <= 2 && !slices.ContainsFunc(parts, func(p string) bool { return !validSegment(p) })
}

func ValidVersion(version string) bool { return validSegment(version) }

// ValidFile accepts a relative file path the client can turn into a URL
// without escaping: the stock client refuses one with a query, fragment or
// parameter mark, and a percent sign would be read as an escape.
func ValidFile(p string) bool {
	return p != "" && len(p) <= 1024 && utf8.ValidString(p) && path.Clean(p) == p && p != "." && !strings.HasPrefix(p, "/") &&
		p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsAny(p, `\?#;%`) && !strings.ContainsFunc(p, unicode.IsControl) &&
		!slices.ContainsFunc(strings.Split(p, "/"), func(s string) bool { return strings.TrimSpace(s) != s || strings.Trim(s, ".") == "" })
}

// Entity is one version of a model or dataset.
type Entity struct{ Kind, Name, Version string }

func (e Entity) Valid() bool {
	return Kinds[e.Kind] != "" && ValidName(e.Name) && ValidVersion(e.Version)
}

// Prefix holds every version and object of the entity.
func (e Entity) Prefix() string { return Kinds[e.Kind] + "/" + e.Name + "/" }

func (e Entity) ManifestPath() string {
	return e.Prefix() + e.Version + "/" + e.Kind + "-manifest.json"
}

func (e Entity) FilePath(slot, file string) string {
	return e.Prefix() + e.Version + "/" + slot + "/" + file
}

func (e Entity) ObjectPath(sha256 string) string { return e.Prefix() + "objects/" + sha256 }

// ParseEntity splits FOLDER/[NAMESPACE/]NAME/VERSION/REST. The reserved words
// make the split unique.
func ParseEntity(p string) (Entity, string, bool) {
	parts := strings.Split(p, "/")
	kind, ok := KindOf(parts[0])
	if !ok {
		return Entity{}, "", false
	}
	for _, names := range []int{1, 2} {
		if len(parts) < names+3 {
			break
		}
		e := Entity{kind, strings.Join(parts[1:names+1], "/"), parts[names+1]}
		rest := strings.Join(parts[names+2:], "/")
		if e.Valid() && (rest == kind+"-manifest.json" || slotFile(rest)) {
			return e, rest, true
		}
	}
	return Entity{}, "", false
}

func slotFile(rest string) bool {
	slot, file, ok := strings.Cut(rest, "/")
	return ok && ValidSlot(slot) && ValidFile(file)
}

func ValidSlot(slot string) bool { return slot == "files" || slot == "dependencies" || slot == "code" }

type Checksums struct {
	SHA256 string `json:"sha2"`
}

// File is one stored file as the client's manifest names it.
type File struct {
	Path      string    `json:"artifact_path"`
	Size      int64     `json:"size"`
	Checksums Checksums `json:"checksums"`
}

func (f File) valid() bool {
	return ValidFile(f.Path) && f.Size >= 0 && f.Size <= maxFileBytes && digest.MatchString(f.Checksums.SHA256)
}

type Format struct {
	Framework           string `json:"framework"`
	FrameworkVersion    string `json:"framework_version"`
	SerializationFormat string `json:"serialization_format"`
	Runtime             string `json:"runtime"`
	RuntimeVersion      string `json:"runtime_version"`
}

// Manifest is the stored form: the client's own fields and the coordinate
// and properties it sent beside them.
type Manifest struct {
	Kind         string            `json:"entity_type"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Created      string            `json:"created_date"`
	Format       *Format           `json:"model_format,omitempty"`
	Models       []File            `json:"model_artifacts,omitempty"`
	Datasets     []File            `json:"dataset_artifacts,omitempty"`
	Dependencies []File            `json:"dependency_artifacts,omitempty"`
	Code         *File             `json:"code_artifacts,omitempty"`
	Properties   map[string]string `json:"properties,omitempty"`
}

func (m Manifest) Entity() Entity { return Entity{m.Kind, m.Name, m.Version} }

// Slot lists the files of one kind.
func (m Manifest) Slot(slot string) []File {
	switch slot {
	case "files":
		if m.Kind == "dataset" {
			return m.Datasets
		}
		return m.Models
	case "dependencies":
		return m.Dependencies
	case "code":
		if m.Code != nil {
			return []File{*m.Code}
		}
	}
	return nil
}

func (m Manifest) Find(slot, file string) (File, bool) {
	for _, f := range m.Slot(slot) {
		if f.Path == file {
			return f, true
		}
	}
	return File{}, false
}

// Files lists every file by digest once.
func (m Manifest) Files() map[string]int64 {
	out := map[string]int64{}
	for _, slot := range []string{"files", "dependencies", "code"} {
		for _, f := range m.Slot(slot) {
			out[f.Checksums.SHA256] = f.Size
		}
	}
	return out
}

func text(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

func (m Manifest) Valid() bool {
	if !m.Entity().Valid() || !created.MatchString(m.Created) || len(m.Properties) > maxProperties ||
		(m.Kind == "model") != (m.Format != nil) || m.Kind == "model" && m.Datasets != nil ||
		m.Kind == "dataset" && (m.Models != nil || m.Dependencies != nil || m.Code != nil) {
		return false
	}
	if f := m.Format; f != nil && (!text(f.Framework, 128) || !text(f.FrameworkVersion, 128) || !text(f.SerializationFormat, 128) || !text(f.Runtime, 128) || !text(f.RuntimeVersion, 128)) {
		return false
	}
	for k, v := range m.Properties {
		if k == "" || !text(k, 128) || !text(v, 1024) {
			return false
		}
	}
	count := 0
	sizes := map[string]int64{}
	for _, slot := range []string{"files", "dependencies", "code"} {
		names := map[string]bool{}
		for _, f := range m.Slot(slot) {
			count++
			size, seen := sizes[f.Checksums.SHA256]
			if count > MaxFiles || !f.valid() || names[f.Path] || seen && size != f.Size {
				return false
			}
			names[f.Path], sizes[f.Checksums.SHA256] = true, f.Size
		}
		// A path cannot be both a file and a directory.
		for name := range names {
			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				if names[dir] {
					return false
				}
			}
		}
	}
	return count > 0
}

// Encode returns the one stored form of a manifest.
func Encode(m Manifest) ([]byte, error) {
	for _, list := range [][]File{m.Models, m.Datasets, m.Dependencies} {
		slices.SortFunc(list, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	}
	if !m.Valid() {
		return nil, ErrManifest
	}
	data, err := json.Marshal(m, json.Deterministic(true))
	if err != nil || len(data) > MaxManifestBytes {
		return nil, ErrManifest
	}
	return data, nil
}

// Parse reads the manifest a client or an upstream sends for e. Fields it
// does not know are ignored; the coordinate, when given, must be e's.
func Parse(raw []byte, e Entity, properties map[string]string) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > MaxManifestBytes || json.Unmarshal(raw, &m) != nil ||
		m.Kind != "" && m.Kind != e.Kind || m.Name != "" && m.Name != e.Name || m.Version != "" && m.Version != e.Version {
		return Manifest{}, ErrManifest
	}
	m.Kind, m.Name, m.Version = e.Kind, e.Name, e.Version
	if properties != nil {
		m.Properties = properties
	}
	if !m.Valid() {
		return Manifest{}, ErrManifest
	}
	return m, nil
}
