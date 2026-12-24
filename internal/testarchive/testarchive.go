// SPDX-License-Identifier: BUSL-1.1

// Package testarchive builds archives for fuzz targets, so that fuzzed text
// reaches the parsers behind a valid container.
package testarchive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"testing"
)

// Tar stores regular files of a name and a body. A name that tar cannot hold
// is left out.
func Tar(files ...[2]string) []byte {
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, file := range files {
		if w.WriteHeader(&tar.Header{Name: file[0], Mode: 0o644, Size: int64(len(file[1])), Typeflag: tar.TypeReg}) == nil {
			_, _ = w.Write([]byte(file[1]))
		}
	}
	_ = w.Close()
	return out.Bytes()
}

// Gzip compresses a body.
func Gzip(body []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(body)
	_ = w.Close()
	return out.Bytes()
}

// TarGz is a gzip-compressed Tar.
func TarGz(files ...[2]string) []byte { return Gzip(Tar(files...)) }

// Zip compresses files of a name and a body.
func Zip(files ...[2]string) []byte { return zipped(zip.Deflate, files) }

// ZipStored stores files of a name and a body as they are.
func ZipStored(files ...[2]string) []byte { return zipped(zip.Store, files) }

func zipped(method uint16, files [][2]string) []byte {
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, file := range files {
		if member, err := w.CreateHeader(&zip.FileHeader{Name: file[0], Method: method}); err == nil {
			_, _ = member.Write([]byte(file[1]))
		}
	}
	_ = w.Close()
	return out.Bytes()
}

// Case is one parser of a package, with a seed that it accepts. Name is a
// path or another short text and Body a document.
type Case struct {
	Name, Body string
	Parse      func(t *testing.T, name string, body []byte)
}

// Fuzz runs one fuzz target over several parsers. The parsers must return for
// every input; what else they promise is up to each case.
func Fuzz(f *testing.F, cases ...Case) {
	for n, c := range cases {
		f.Add(uint8(n), c.Name, []byte(c.Body))
	}
	f.Fuzz(func(t *testing.T, which uint8, name string, body []byte) {
		cases[int(which)%len(cases)].Parse(t, name, body)
	})
}

// Same reports a path that was accepted under a second spelling.
func Same(t *testing.T, accepted bool, rebuilt, path string) {
	t.Helper()
	if accepted && rebuilt != path {
		t.Fatalf("accepted %q, which names %q", path, rebuilt)
	}
}

// Path is a case for a path parser. parse returns the path that what it read
// stands for.
func Path(seed string, parse func(path string) (rebuilt string, accepted bool)) Case {
	return Case{Name: seed, Parse: func(t *testing.T, name string, _ []byte) {
		rebuilt, accepted := parse(name)
		Same(t, accepted, rebuilt, name)
	}}
}

// Seed reads a file under testdata.
func Seed(f *testing.F, name string) string {
	f.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		f.Fatal(err)
	}
	return string(raw)
}
