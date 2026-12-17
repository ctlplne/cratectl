// SPDX-License-Identifier: BUSL-1.1

// Package bower turns a published Bower package version into the git
// objects stock bower reads over git's dumb HTTP protocol (ADR 0151): one
// deterministic commit per version whose tree holds the package's files.
package bower

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Masterminds/semver/v3"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

const (
	MaxPackageBytes = 64 << 20
	maxFiles        = 10000
)

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	objectRE = regexp.MustCompile(`^objects/[0-9a-f]{2}/[0-9a-f]{38}$`)
)

// ValidName reports whether a package name is acceptable.
func ValidName(name string) bool { return nameRE.MatchString(name) && !strings.Contains(name, "..") }

// ParsePackagePath splits NAME/VERSION.tar.gz.
func ParsePackagePath(p string) (name, version string, ok bool) {
	name, file, found := strings.Cut(p, "/")
	file, gz := strings.CutSuffix(file, ".tar.gz")
	if !found || !gz || !ValidName(name) {
		return "", "", false
	}
	v, err := semver.StrictNewVersion(file)
	if err != nil || v.String() != file {
		return "", "", false
	}
	return name, file, true
}

// ParseObjectPath splits NAME.git/objects/xx/yyyy into the package and the
// object ID.
func ParseObjectPath(p string) (name, id string, ok bool) {
	repo, rest, found := strings.Cut(p, ".git/")
	if !found || !ValidName(repo) || !objectRE.MatchString(rest) {
		return "", "", false
	}
	return repo, rest[8:10] + rest[11:], true
}

// ObjectPath is where an object lives.
func ObjectPath(name, id string) string { return name + ".git/objects/" + id[:2] + "/" + id[2:] }

// Object is one loose git object: its ID and zlib-compressed bytes.
type Object struct {
	ID    string
	Bytes []byte
}

type file struct {
	path string
	mode string
	data []byte
}

// Build checks a package tarball (bower.json at its root, or under one
// top-level directory, naming the package) and returns its git objects and
// commit ID. Identical inputs give identical objects.
func Build(raw []byte, name, version string) ([]Object, string, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, "", errors.New("the package is not a gzip tarball")
	}
	tr := tar.NewReader(io.LimitReader(gz, 4*MaxPackageBytes))
	files := []file{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", errors.New("the tarball is unreadable")
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, "", errors.New("the tarball may hold only regular files and directories")
		}
		clean := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\x00") || strings.Contains(clean, "\\") {
			return nil, "", errors.New("the tarball holds an unsafe path")
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxPackageBytes+1))
		total += int64(len(data))
		if err != nil || total > 4*MaxPackageBytes || len(files) >= maxFiles {
			return nil, "", errors.New("the package exceeds its size or file limits")
		}
		mode := "100644"
		if h.Mode&0o111 != 0 {
			mode = "100755"
		}
		files = append(files, file{clean, mode, data})
	}
	// Strip one top-level directory shared by every file.
	if len(files) > 0 {
		if top, _, ok := strings.Cut(files[0].path, "/"); ok {
			shared := true
			for _, f := range files {
				if !strings.HasPrefix(f.path, top+"/") {
					shared = false
				}
			}
			if shared {
				for n := range files {
					files[n].path = strings.TrimPrefix(files[n].path, top+"/")
				}
			}
		}
	}
	var manifest struct {
		Name string `json:"name"`
	}
	found := false
	for _, f := range files {
		if f.path == "bower.json" {
			found = json.Unmarshal(f.data, &manifest) == nil
		}
	}
	if !found || manifest.Name != name {
		return nil, "", errors.New("bower.json at the package root must name the package")
	}
	objects := []Object{}
	seen := map[string]bool{}
	emit := func(kind string, content []byte) (string, error) {
		id := crypt.GitObjectID(kind, content)
		if seen[id] {
			return id, nil
		}
		seen[id] = true
		var z bytes.Buffer
		w, _ := zlib.NewWriterLevel(&z, zlib.BestCompression)
		w.Write([]byte(kind + " " + itoa(len(content)) + "\x00"))
		w.Write(content)
		if err := w.Close(); err != nil {
			return "", err
		}
		objects = append(objects, Object{ID: id, Bytes: z.Bytes()})
		return id, nil
	}
	type entry struct{ mode, name, id string }
	var writeTree func(prefix string) (string, error)
	writeTree = func(prefix string) (string, error) {
		entries := map[string]entry{}
		dirs := map[string]bool{}
		for _, f := range files {
			rest, ok := strings.CutPrefix(f.path, prefix)
			if !ok {
				continue
			}
			if dir, _, nested := strings.Cut(rest, "/"); nested {
				dirs[dir] = true
				continue
			}
			id, err := emit("blob", f.data)
			if err != nil {
				return "", err
			}
			entries[rest] = entry{f.mode, rest, id}
		}
		for dir := range dirs {
			id, err := writeTree(prefix + dir + "/")
			if err != nil {
				return "", err
			}
			entries[dir+"/"] = entry{"40000", dir, id}
		}
		keys := make([]string, 0, len(entries))
		for k := range entries {
			keys = append(keys, k)
		}
		// Git orders entries by name, comparing a tree as if its name ended in "/".
		sort.Strings(keys)
		var tree bytes.Buffer
		for _, k := range keys {
			e := entries[k]
			id, _ := hex.DecodeString(e.id)
			tree.WriteString(e.mode + " " + e.name + "\x00")
			tree.Write(id)
		}
		return emit("tree", tree.Bytes())
	}
	treeID, err := writeTree("")
	if err != nil {
		return nil, "", err
	}
	commit := "tree " + treeID + "\nauthor cratectl <cratectl@invalid> 0 +0000\ncommitter cratectl <cratectl@invalid> 0 +0000\n\n" + name + " " + version + "\n"
	commitID, err := emit("commit", []byte(commit))
	return objects, commitID, err
}

// CheckObject verifies a loose object's bytes against its ID.
func CheckObject(id string, compressed []byte) error {
	z, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return errors.New("not a zlib git object")
	}
	raw, err := io.ReadAll(io.LimitReader(z, 4*MaxPackageBytes+64))
	if err != nil {
		return errors.New("unreadable git object")
	}
	header, content, ok := bytes.Cut(raw, []byte{0})
	kind, size, _ := strings.Cut(string(header), " ")
	if !ok || (kind != "blob" && kind != "tree" && kind != "commit") || size != itoa(len(content)) || crypt.GitObjectID(kind, content) != id {
		return errors.New("the git object does not match its ID")
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}
