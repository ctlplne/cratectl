// SPDX-License-Identifier: BUSL-1.1
package hfhub

import (
	"strings"
	"testing"
)

func TestBlobIDMatchesGit(t *testing.T) {
	// git hash-object of "hello\n" and of the empty file.
	if got := BlobID([]byte("hello\n")); got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Fatal(got)
	}
	if got := BlobID(nil); got != "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391" {
		t.Fatal(got)
	}
	oid := strings.Repeat("a", 64)
	if p := LFSPointer(oid, 12); p != "version https://git-lfs.github.com/spec/v1\noid sha256:"+oid+"\nsize 12\n" {
		t.Fatal(p)
	}
}

func commit(files ...File) Commit {
	return Commit{Format: 1, Type: "model", Repo: "demo/tiny", Branch: Branch, Author: "owner", Summary: "add", Created: "2026-12-04T00:00:00.000000000Z", Files: files}
}

func file(p string, lfs bool) File {
	return File{Path: p, SHA256: strings.Repeat("b", 64), Size: 3, LFS: lfs, BlobID: strings.Repeat("c", 40)}
}

func TestCommitEncodingIsCanonicalAndBound(t *testing.T) {
	c := commit(file("README.md", false), file("weights/model.safetensors", true))
	data, id, err := Encode(c)
	if err != nil || !CommitID.MatchString(id) {
		t.Fatal(err, id)
	}
	again, id2, _ := Encode(c)
	if string(again) != string(data) || id2 != id {
		t.Fatal("encoding is not deterministic")
	}
	if d, err := Decode(data, id); err != nil || len(d.Files) != 2 {
		t.Fatal("decode", err)
	}
	if _, err := Decode(data, strings.Repeat("0", 40)); err == nil {
		t.Fatal("a commit decoded under another ID")
	}
	if _, err := Decode([]byte(strings.Replace(string(data), `"format":1`, `"format": 1`, 1)), id); err == nil {
		t.Fatal("non-canonical bytes accepted")
	}
	if _, err := Decode([]byte(strings.Replace(string(data), `"format":1,`, `"format":1,"extra":1,`, 1)), id); err == nil {
		t.Fatal("unknown member accepted")
	}
	c.Parent = id
	if _, child, err := Encode(c); err != nil || child == id {
		t.Fatal("child commit", err)
	}
}

func TestCommitRejectsInvalidTrees(t *testing.T) {
	big := file("big.bin", false)
	big.Size = RegularLimit
	for label, c := range map[string]Commit{
		"unsorted":             commit(file("b", false), file("a", false)),
		"duplicate":            commit(file("a", false), file("a", false)),
		"file and directory":   commit(file("a", false), file("a/b", false)),
		"nested directory":     commit(file("a", false), file("a/b/c", false), file("z", false)),
		"escaping path":        commit(file("../x", false)),
		"git directory":        commit(file("x/.git/config", false)),
		"absolute path":        commit(file("/etc/passwd", false)),
		"large regular file":   commit(big),
		"invalid branch":       func() Commit { c := commit(); c.Branch = "dev/x"; return c }(),
		"commit-shaped branch": func() Commit { c := commit(); c.Branch = strings.Repeat("a", 40); return c }(),
		"bad parent":           func() Commit { c := commit(); c.Parent = "HEAD"; return c }(),
		"bad repository":       func() Commit { c := commit(); c.Repo = "tiny"; return c }(),
		"space repository":     func() Commit { c := commit(); c.Type = "space"; return c }(),
		"bad object checksum":  commit(File{Path: "a", SHA256: "x", Size: 1, BlobID: strings.Repeat("c", 40)}),
	} {
		if _, _, err := Encode(c); err == nil {
			t.Error(label, "accepted")
		}
	}
}

func TestNamesAndPaths(t *testing.T) {
	for _, ok := range []string{"demo/tiny", "Org-1/model.v2_x"} {
		if !ValidRepoID(ok) {
			t.Error("rejected", ok)
		}
	}
	for _, bad := range []string{"tiny", "a/b/c", "demo/-x", "demo/a--b", "demo/a..b", "demo/x.git", "demo/" + strings.Repeat("a", 97)} {
		if ValidRepoID(bad) {
			t.Error("accepted", bad)
		}
	}
	for _, bad := range []string{"", ".", "a/../b", "a//b", "./a", "a/", "a\\b", "a\nb", ".git/HEAD"} {
		if ValidPath(bad) {
			t.Error("accepted path", bad)
		}
	}
	if !Regular(10, []byte("{}")) || Regular(10, []byte{1, 0, 2}) || Regular(RegularLimit, []byte("x")) {
		t.Fatal("upload modes")
	}
}

func TestTreeListing(t *testing.T) {
	c := commit(file("README.md", false), file("data/a/x.bin", true), file("data/b.txt", false))
	names := func(entries []Entry) string {
		var out []string
		for _, e := range entries {
			kind := "f:"
			if e.Directory {
				kind = "d:"
			}
			out = append(out, kind+e.Path)
		}
		return strings.Join(out, ",")
	}
	if root, ok := c.Tree("", false); !ok || names(root) != "d:data,f:README.md" {
		t.Fatal(names(root))
	}
	if all, _ := c.Tree("", true); names(all) != "d:data,d:data/a,f:README.md,f:data/a/x.bin,f:data/b.txt" {
		t.Fatal(names(all))
	}
	if sub, ok := c.Tree("data", false); !ok || names(sub) != "d:data/a,f:data/b.txt" {
		t.Fatal(names(sub))
	}
	if _, ok := c.Tree("missing", false); ok {
		t.Fatal("missing directory listed")
	}
	if f, ok := c.Lookup("data/b.txt"); !ok || f.LFS {
		t.Fatal("lookup")
	}
}

func TestRefsAndTags(t *testing.T) {
	for _, ok := range []string{"main", "dev", "v1.0", "release-2026_12", "A1"} {
		if !ValidRef(ok) {
			t.Fatal("refused", ok)
		}
	}
	for _, bad := range []string{"", "-x", ".hidden", "a/b", "a..b", "x.lock", strings.Repeat("a", 40), strings.Repeat("x", 101), "tab\tname", "ünicode"} {
		if ValidRef(bad) {
			t.Fatal("accepted", bad)
		}
	}
	tag := Tag{Format: 1, Type: "model", Repo: "demo/tiny", Name: "v1", Commit: strings.Repeat("c", 40), Author: "a", Message: "first", Created: "2026-12-18T00:00:00Z"}
	data, err := EncodeTag(tag)
	if err != nil || !strings.Contains(string(data), `"commit":"`+tag.Commit+`"`) {
		t.Fatal(string(data), err)
	}
	for label, bad := range map[string]func(Tag) Tag{
		"bad name":   func(t Tag) Tag { t.Name = "a/b"; return t },
		"bad commit": func(t Tag) Tag { t.Commit = "HEAD"; return t },
		"bad repo":   func(t Tag) Tag { t.Repo = "tiny"; return t },
		"bad type":   func(t Tag) Tag { t.Type = "space"; return t },
		"bad format": func(t Tag) Tag { t.Format = 2; return t },
	} {
		if _, err := EncodeTag(bad(tag)); err == nil {
			t.Fatal("encoded", label)
		}
	}
}
