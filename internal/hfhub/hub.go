// SPDX-License-Identifier: BUSL-1.1

// Package hfhub holds the repository model cratectl serves to Hugging Face
// Hub clients: model and dataset repositories whose revisions are immutable
// commit documents naming content-addressed file objects. It never loads or
// deserializes repository content; files are inert bytes.
package hfhub

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"hash"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const (
	// MaxFiles bounds one revision's tree.
	MaxFiles = 20000
	// MaxCommitBytes bounds one commit document.
	MaxCommitBytes = 8 << 20
	// RegularLimit is the largest file sent inline in a commit; larger or
	// binary files go through the LFS batch API, as on the Hub.
	RegularLimit = 10 << 20
	maxPathBytes = 1000
	maxTextBytes = 4096
	// Branch is a repository's default branch, created with it.
	Branch = "main"
)

var ErrHub = errors.New("invalid or unsupported hugging face repository content")

var (
	idPart  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	sha256H = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// CommitID matches a revision given as a commit ID.
	CommitID = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Plural maps a client repository type to its URL and storage directory.
func Plural(kind string) (string, bool) {
	switch kind {
	case "model":
		return "models", true
	case "dataset":
		return "datasets", true
	}
	return "", false
}

// ValidRepoID accepts NAMESPACE/NAME with the Hub's character rules.
func ValidRepoID(id string) bool {
	namespace, name, ok := strings.Cut(id, "/")
	return ok && validIDPart(namespace) && validIDPart(name)
}

func validIDPart(part string) bool {
	return idPart.MatchString(part) && !strings.Contains(part, "--") && !strings.Contains(part, "..") && !strings.HasSuffix(part, ".git")
}

// ValidPath accepts a clean relative file path without a .git component.
func ValidPath(p string) bool {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || path.IsAbs(p) || path.Clean(p) != p || strings.Contains(p, "\\") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for part := range strings.SplitSeq(p, "/") {
		if part == "." || part == ".." || part == ".git" {
			return false
		}
	}
	return true
}

// Regular reports whether a file is committed inline: small and with no NUL
// byte in its leading sample. Other files are LFS objects.
func Regular(size int64, sample []byte) bool {
	return size >= 0 && size < RegularLimit && !bytes.Contains(sample, []byte{0})
}

// BlobHasher returns git's blob hash for content of a known size: SHA-1 over
// "blob SIZE\0" and the bytes.
func BlobHasher(size int64) hash.Hash {
	h := crypt.CompatibilityHash("sha1")
	_, _ = h.Write([]byte("blob " + strconv.FormatInt(size, 10) + "\x00"))
	return h
}

// LFSPointer is the git pointer file for an LFS object.
func LFSPointer(oid string, size int64) string {
	return "version https://git-lfs.github.com/spec/v1\noid sha256:" + oid + "\nsize " + strconv.FormatInt(size, 10) + "\n"
}

// BlobID is the git blob hash of a file: of its bytes for a regular file,
// of its pointer for an LFS object.
func BlobID(content []byte) string {
	h := BlobHasher(int64(len(content)))
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// File is one tracked file of a revision.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	LFS    bool   `json:"lfs"`
	BlobID string `json:"blob_id"`
}

// Commit is an immutable revision document. Its ID is the SHA-1 of its
// canonical encoding.
type Commit struct {
	Format      int    `json:"format"`
	Type        string `json:"type"`
	Repo        string `json:"repo"`
	Branch      string `json:"branch"`
	Parent      string `json:"parent"`
	Author      string `json:"author"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Created     string `json:"created"`
	Files       []File `json:"files"`
}

// Encode validates a commit and returns its canonical bytes and ID.
func Encode(c Commit) ([]byte, string, error) {
	if c.Files == nil {
		c.Files = []File{}
	}
	if err := c.validate(); err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(c, json.Deterministic(true))
	if err != nil || len(data) > MaxCommitBytes {
		return nil, "", ErrHub
	}
	h := crypt.CompatibilityHash("sha1")
	_, _ = h.Write(data)
	return data, hex.EncodeToString(h.Sum(nil)), nil
}

// Decode reads a stored commit and checks that it is canonical, so its ID
// and bytes are bound to each other.
func Decode(data []byte, id string) (Commit, error) {
	var c Commit
	if len(data) > MaxCommitBytes || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil {
		return Commit{}, ErrHub
	}
	again, oid, err := Encode(c)
	if err != nil || oid != id || !bytes.Equal(again, data) {
		return Commit{}, ErrHub
	}
	return c, nil
}

// refName is a branch or tag name: one path segment, so a ref never needs
// escaping in a URL.
var refName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// ValidRef reports a branch or tag name cratectl serves. A ref is never
// shaped like a commit ID, so a revision names one thing.
func ValidRef(name string) bool {
	return refName.MatchString(name) && !CommitID.MatchString(name) && !strings.Contains(name, "..") && !strings.HasSuffix(name, ".lock")
}

// Tag names one commit of a repository; it never moves.
type Tag struct {
	Format  int    `json:"format"`
	Type    string `json:"type"`
	Repo    string `json:"repo"`
	Name    string `json:"name"`
	Commit  string `json:"commit"`
	Author  string `json:"author"`
	Message string `json:"message"`
	Created string `json:"created"`
}

// EncodeTag validates a tag and returns its canonical bytes.
func EncodeTag(t Tag) ([]byte, error) {
	if _, ok := Plural(t.Type); !ok || t.Format != 1 || !ValidRepoID(t.Repo) || !ValidRef(t.Name) || !CommitID.MatchString(t.Commit) ||
		!text(t.Author, 256) || !text(t.Message, maxTextBytes) || !text(t.Created, 64) {
		return nil, ErrHub
	}
	data, err := json.Marshal(t, json.Deterministic(true))
	if err != nil || len(data) > MaxCommitBytes {
		return nil, ErrHub
	}
	return data, nil
}

func (c Commit) validate() error {
	if c.Format != 1 || !ValidRepoID(c.Repo) || !ValidRef(c.Branch) || c.Parent != "" && !CommitID.MatchString(c.Parent) ||
		len(c.Files) > MaxFiles || !text(c.Author, 256) || !text(c.Summary, maxTextBytes) || !text(c.Description, 64<<10) || !text(c.Created, 64) {
		return ErrHub
	}
	if _, ok := Plural(c.Type); !ok {
		return ErrHub
	}
	for n, f := range c.Files {
		if !ValidPath(f.Path) || !sha256H.MatchString(f.SHA256) || f.Size < 0 || !CommitID.MatchString(f.BlobID) || !f.LFS && f.Size >= RegularLimit {
			return ErrHub
		}
		if n > 0 && c.Files[n-1].Path >= f.Path {
			return ErrHub
		}
	}
	// A path cannot be both a file and a directory.
	for n := range c.Files {
		for dir := path.Dir(c.Files[n].Path); dir != "."; dir = path.Dir(dir) {
			if _, found := slices.BinarySearchFunc(c.Files, dir, func(f File, p string) int { return strings.Compare(f.Path, p) }); found {
				return ErrHub
			}
		}
	}
	return nil
}

func text(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// Lookup returns the file at a path.
func (c Commit) Lookup(p string) (File, bool) {
	n, found := slices.BinarySearchFunc(c.Files, p, func(f File, p string) int { return strings.Compare(f.Path, p) })
	if !found {
		return File{}, false
	}
	return c.Files[n], true
}

// Entry is one tree listing entry: a file or a directory.
type Entry struct {
	File
	Directory bool
}

// Tree lists the entries under dir ("" for the root): every file below it
// when recursive, otherwise its immediate files and directories. Directories
// are listed before files at the same level, as the Hub does, and ok is false
// when dir names neither the root nor a directory.
func (c Commit) Tree(dir string, recursive bool) ([]Entry, bool) {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	seen := map[string]bool{}
	var dirs, files []Entry
	found := dir == ""
	for _, f := range c.Files {
		rest, ok := strings.CutPrefix(f.Path, prefix)
		if !ok {
			continue
		}
		found = true
		if recursive {
			parts := strings.Split(rest, "/")
			for n := 1; n < len(parts); n++ {
				d := prefix + strings.Join(parts[:n], "/")
				if !seen[d] {
					seen[d] = true
					dirs = append(dirs, Entry{File: File{Path: d}, Directory: true})
				}
			}
			files = append(files, Entry{File: f})
			continue
		}
		if head, _, nested := strings.Cut(rest, "/"); nested {
			if d := prefix + head; !seen[d] {
				seen[d] = true
				dirs = append(dirs, Entry{File: File{Path: d}, Directory: true})
			}
			continue
		}
		files = append(files, Entry{File: f})
	}
	return append(dirs, files...), found
}
