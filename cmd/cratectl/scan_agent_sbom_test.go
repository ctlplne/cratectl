// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	kind       byte
}

func gzipTar(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: e.kind}
		if e.kind == tar.TypeSymlink {
			h.Size, h.Linkname = 0, e.body
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.kind == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("archive")
	}
	return out.Bytes()
}

// A package unpacks to its regular files only: links are skipped, and an
// entry naming a path outside the destination refuses the whole package.
func TestUnpackPackageKeepsRegularFilesInsideTheDestination(t *testing.T) {
	dst := t.TempDir()
	err := unpackPackage(gzipTar(t, entry{"package/package.json", `{"name":"x"}`, tar.TypeReg}, entry{"./package/lib/index.js", "1", tar.TypeReg},
		entry{"package/escape", "../../outside", tar.TypeSymlink}), dst)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "package", "lib", "index.js")); err != nil || string(got) != "1" {
		t.Fatal("unpacked file", err, string(got))
	}
	if _, err := os.Lstat(filepath.Join(dst, "package", "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a symbolic link was unpacked", err)
	}
	for _, name := range []string{"../evil", "/etc/evil", "a/../../evil", "..", `dir\evil`} {
		if err := unpackPackage(gzipTar(t, entry{name, "x", tar.TypeReg}), t.TempDir()); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatal("accepted an unsafe name", name, err)
		}
	}
}

// Zip archives (wheels, NuGet packages) and plain tars (gems) unpack too;
// other bytes are not archives and are staged as they are.
func TestUnpackPackageReadsZipAndPlainTar(t *testing.T) {
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, _ := zw.Create("sample-1.0.dist-info/METADATA")
	w.Write([]byte("Name: sample\nVersion: 1.0\n"))
	zw.Close()
	dst := t.TempDir()
	if err := unpackPackage(z.Bytes(), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "sample-1.0.dist-info", "METADATA")); err != nil {
		t.Fatal("zip entry", err)
	}
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	tw.WriteHeader(&tar.Header{Name: "metadata.gz", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	tw.Write([]byte("abc"))
	tw.Close()
	if err := unpackPackage(plain.Bytes(), t.TempDir()); err != nil {
		t.Fatal("plain tar", err)
	}
	if err := unpackPackage([]byte("#!/bin/sh\necho not an archive\n"), t.TempDir()); !errors.Is(err, errNotArchive) {
		t.Fatal("a plain file was treated as an archive", err)
	}
}
