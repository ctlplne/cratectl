// SPDX-License-Identifier: BUSL-1.1
package apk

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

// The fixture was built by stock abuild 3.16 (Alpine 3.23) and the expected
// entry generated from it by stock apk index (apk-tools 3.0.9).
func TestStanzaMatchesApkIndex(t *testing.T) {
	raw, err := os.ReadFile("testdata/cratectl-apk-hello-2.0-r1.apk")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Inspect(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/apkindex-reference.txt")
	if err != nil {
		t.Fatal(err)
	}
	if p.Stanza() != string(want) {
		t.Fatalf("stanza differs from apk index:\n%s", p.Stanza())
	}
	if p.Path() != "noarch/cratectl-apk-hello-2.0-r1.apk" {
		t.Fatal(p.Path())
	}
	for name, damaged := range map[string][]byte{"empty": nil, "truncated": raw[:300], "garbage": bytes.Repeat([]byte{7}, 100)} {
		if _, err := Inspect(bytes.NewReader(damaged), int64(len(damaged))); !errors.Is(err, ErrPackage) {
			t.Fatal(name, err)
		}
	}
}

func TestIndexSigning(t *testing.T) {
	index, err := UnsignedIndex([]string{"P:a\nV:1-r0\n\n"})
	if err != nil {
		t.Fatal(err)
	}
	again, _ := UnsignedIndex([]string{"P:a\nV:1-r0\n\n"})
	if !bytes.Equal(index, again) {
		t.Fatal("unsigned index is not deterministic")
	}
	raw, _ := os.ReadFile("testdata/cratectl-apk-hello-2.0-r1.apk")
	// A package starts with a signature member, as a signed index does.
	signed := append(append([]byte{}, raw[:699]...), index...)
	unsigned, err := SplitSigned(signed)
	if err != nil || !bytes.Equal(unsigned, index) {
		t.Fatal("split", err)
	}
	if _, err := SplitSigned(index); err == nil {
		t.Fatal("an unsigned index split")
	}
}

func TestPaths(t *testing.T) {
	for path, want := range map[string]bool{"x86_64/a-1.0-r0.apk": true, "noarch/a-1.0-r0.apk": true, "sparc/a-1.0-r0.apk": false, "x86_64/../a.apk": false, "x86_64/APKINDEX.tar.gz": false} {
		if _, _, ok := ParsePath(path); ok != want {
			t.Fatal(path)
		}
	}
}

func TestIndexChecksums(t *testing.T) {
	raw, _ := os.ReadFile("testdata/cratectl-apk-hello-2.0-r1.apk")
	p, err := Inspect(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	index, err := UnsignedIndex([]string{p.Stanza(), "C:Q1x\nP:other\nV:1-r0\n\n"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := IndexChecksums(append(append([]byte{}, raw[:699]...), index...))
	if err != nil || got["cratectl-apk-hello-2.0-r1.apk"] != p.Checksum || got["other-1-r0.apk"] != "Q1x" || len(got) != 2 {
		t.Fatal(got, err)
	}
	if _, err := IndexChecksums(index); err == nil {
		t.Fatal("an unsigned index parsed")
	}
}
