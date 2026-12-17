// SPDX-License-Identifier: BUSL-1.1
package podspec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"testing"
)

func archive(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, h := range headers {
		w.WriteHeader(h)
		if h.Typeflag == tar.TypeReg {
			w.Write(make([]byte, h.Size))
		}
	}
	w.Close()
	gz.Close()
	return b.Bytes()
}

func TestPathsShardsAndSpecs(t *testing.T) {
	c := Coordinate{"AcmeKit", "1.0.0"}
	if got, kind, ok := ParsePath(c.ArchivePath()); !ok || kind != "archive" || got != c {
		t.Fatal("archive path")
	}
	if _, kind, ok := ParsePath(c.SpecPath()); !ok || kind != "spec" {
		t.Fatal("spec path")
	}
	for _, bad := range []string{"pods/../x/1.0/x-1.0.tar.gz", "pods/Acme/1.0/Other-1.0.tar.gz", "pods/Acme/01.0/Acme-01.0.tar.gz", "specs/Acme/1.0/Acme.podspec.json"} {
		if _, _, ok := ParsePath(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
	// CocoaPods' CDN shards AcmeKit under 8/4/2 (MD5 prefix).
	if s := Shard("AcmeKit"); s[0] != "8" || s[1] != "4" || s[2] != "2" {
		t.Fatal("shard", s)
	}
	served, err := Serve([]byte(`{"name":"AcmeKit","version":"1.0.0","source":{"git":"https://elsewhere.test/x.git"}}`), c, "https://repo.test/a.tar.gz", "ab")
	if err != nil || !bytes.Contains(served, []byte(`"http":"https://repo.test/a.tar.gz"`)) || bytes.Contains(served, []byte("elsewhere")) {
		t.Fatal("serve", string(served), err)
	}
	if _, err := CheckSpec([]byte(`{"name":"Other","version":"1.0.0"}`), c); err == nil {
		t.Fatal("accepted another pod's spec")
	}
}

func TestInspectArchive(t *testing.T) {
	ok := archive(t, &tar.Header{Name: "AcmeKit/Sources/A.swift", Typeflag: tar.TypeReg, Size: 3, Mode: 0644})
	if err := InspectArchive(context.Background(), bytes.NewReader(ok)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		archive(t, &tar.Header{Name: "../escape", Typeflag: tar.TypeReg, Size: 1, Mode: 0644}),
		archive(t, &tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		archive(t),
		[]byte("not gzip"),
	} {
		if err := InspectArchive(context.Background(), bytes.NewReader(bad)); err == nil {
			t.Fatal("accepted a bad archive")
		}
	}
}

func TestServeWithoutDigestLeavesItOut(t *testing.T) {
	c := Coordinate{Name: "AcmeKit", Version: "1.0.0"}
	served, err := Serve([]byte(`{"name":"AcmeKit","version":"1.0.0","source":{"git":"https://elsewhere.test/x.git","tag":"1.0.0"}}`), c, "https://repo.test/a.tar.gz", "")
	if err != nil || !bytes.Contains(served, []byte(`"source":{"http":"https://repo.test/a.tar.gz","type":"tgz"}`)) {
		t.Fatal("serve", string(served), err)
	}
}

func TestGitArchiveURL(t *testing.T) {
	hosts := []string{"https://github.com/", "https://git.example.test/mobile/"}
	commit := "0123456789abcdef0123456789abcdef01234567"
	for _, c := range []struct {
		source map[string]any
		want   string
	}{
		{map[string]any{"git": "https://github.com/Moya/Moya.git", "tag": "15.0.0"}, "https://github.com/Moya/Moya/archive/refs/tags/15.0.0.tar.gz"},
		{map[string]any{"git": "https://GitHub.com/devxoul/Then", "tag": "v3.0.0"}, "https://github.com/devxoul/Then/archive/refs/tags/v3.0.0.tar.gz"},
		{map[string]any{"git": "https://github.com/a/b.git", "commit": commit}, "https://github.com/a/b/archive/" + commit + ".tar.gz"},
		{map[string]any{"git": "https://git.example.test/mobile/kit.git", "tag": "1.0"}, "https://git.example.test/mobile/kit/archive/refs/tags/1.0.tar.gz"},
		// A host outside the prefixes, another owner under a path prefix,
		// ssh and http URLs, submodules, branches, both or neither ref, short
		// commits, unsafe tags and nested paths are not archived.
		{map[string]any{"git": "https://gitlab.com/a/b.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "https://git.example.test/web/kit.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "git@github.com:a/b.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "http://github.com/a/b.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "tag": "1.0", "submodules": true}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "branch": "main"}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "tag": "1.0", "commit": commit}, ""},
		{map[string]any{"git": "https://github.com/a/b.git"}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "commit": "0123456"}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "tag": "release/1.0"}, ""},
		{map[string]any{"git": "https://github.com/a/b.git", "tag": "1..0"}, ""},
		{map[string]any{"git": "https://github.com/a/b/c.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "https://github.com/../b.git", "tag": "1.0"}, ""},
		{map[string]any{"git": "https://user@github.com/a/b.git", "tag": "1.0"}, ""},
		{map[string]any{"http": "https://github.com/a/b/archive/1.0.tar.gz"}, ""},
	} {
		got, ok := GitArchiveURL(hosts, c.source)
		if got != c.want || ok != (c.want != "") {
			t.Fatal("GitArchiveURL", c.source, got, ok)
		}
	}
}
