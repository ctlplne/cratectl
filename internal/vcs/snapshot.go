// SPDX-License-Identifier: BUSL-1.1
package vcs

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Snapshot builds a repository of one parentless commit holding files, by
// slash-separated path: a blob for each file, a tree for each directory and
// the commit, signed by author at when with message. The same files, author,
// time and message always make the same commit. It returns the commit's name
// and every object, the commit first (ADR 0219).
func Snapshot(files map[string][]byte, author string, when time.Time, message string) (string, []Object, error) {
	if len(files) == 0 || len(files) > MaxObjects/2 || author == "" || strings.ContainsAny(author, "\n\x00") || strings.ContainsRune(message, 0) {
		return "", nil, invalid("a snapshot holds 1 to 50000 files and a plain author and message")
	}
	root := &snapshotDir{dirs: map[string]*snapshotDir{}, files: map[string]string{}}
	var objects []Object
	for p, content := range files {
		parts := strings.Split(p, "/")
		for _, part := range parts {
			if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\x00") || len(part) > 255 {
				return "", nil, invalid("a snapshot path must be clean and relative")
			}
		}
		dir := root
		for _, part := range parts[:len(parts)-1] {
			if _, clash := dir.files[part]; clash {
				return "", nil, invalid("a snapshot path is both a file and a directory")
			}
			if dir.dirs[part] == nil {
				dir.dirs[part] = &snapshotDir{dirs: map[string]*snapshotDir{}, files: map[string]string{}}
			}
			dir = dir.dirs[part]
		}
		name := parts[len(parts)-1]
		if dir.dirs[name] != nil {
			return "", nil, invalid("a snapshot path is both a file and a directory")
		}
		id, _ := Encode("blob", content)
		dir.files[name] = id
		objects = append(objects, Object{ID: id, Kind: "blob", Content: content})
	}
	tree, err := root.write(&objects)
	if err != nil {
		return "", nil, err
	}
	stamp := strconv.FormatInt(when.Unix(), 10) + " +0000"
	commit := []byte("tree " + tree + "\nauthor " + author + " " + stamp + "\ncommitter " + author + " " + stamp + "\n\n" + message)
	id, _ := Encode("commit", commit)
	return id, append([]Object{{ID: id, Kind: "commit", Content: commit}}, uniqueObjects(objects)...), nil
}

type snapshotDir struct {
	dirs  map[string]*snapshotDir
	files map[string]string
}

// write writes a directory's tree after its subtrees, entries in git's
// order: by name, a directory's name compared as if it ended in "/".
func (d *snapshotDir) write(objects *[]Object) (string, error) {
	type entry struct{ mode, name, id, key string }
	entries := make([]entry, 0, len(d.dirs)+len(d.files))
	for name, sub := range d.dirs {
		id, err := sub.write(objects)
		if err != nil {
			return "", err
		}
		entries = append(entries, entry{"40000", name, id, name + "/"})
	}
	for name, id := range d.files {
		entries = append(entries, entry{"100644", name, id, name})
	}
	slices.SortFunc(entries, func(a, b entry) int { return strings.Compare(a.key, b.key) })
	var content []byte
	for _, e := range entries {
		raw, err := hex.DecodeString(e.id)
		if err != nil {
			return "", invalid("malformed object name")
		}
		content = append(append(content, e.mode+" "+e.name+"\x00"...), raw...)
	}
	id, _ := Encode("tree", content)
	*objects = append(*objects, Object{ID: id, Kind: "tree", Content: content})
	return id, nil
}

// uniqueObjects keeps the first object of each name: identical files and
// directories share one object.
func uniqueObjects(objects []Object) []Object {
	seen := map[string]bool{}
	out := objects[:0]
	for _, o := range objects {
		if !seen[o.ID] {
			seen[o.ID] = true
			out = append(out, o)
		}
	}
	return out
}
