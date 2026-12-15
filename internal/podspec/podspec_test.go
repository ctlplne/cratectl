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
