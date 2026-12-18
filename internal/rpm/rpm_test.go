// SPDX-License-Identifier: BUSL-1.1
package rpm

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// The fixtures were built by stock rpmbuild (RPM 6.0.2) and the expected
// documents generated from them by stock createrepo_c 1.2.6.
func TestRenderMatchesCreaterepo(t *testing.T) {
	var fragments []Fragments
	for _, name := range []string{"cratectl-base-1.0-1.noarch.rpm", "cratectl-hello-2.1-3.noarch.rpm"} {
		raw, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Inspect(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Fatal(name, err)
		}
		if p.FileName() != name {
			t.Fatal(p.FileName())
		}
		fr := p.Render(crypt.Digest(raw), int64(len(raw)), 1797381998)
		// createrepo_c was run on a flat directory.
		fr.Primary = strings.Replace(fr.Primary, p.Location(), p.FileName(), 1)
		fragments = append(fragments, fr)
	}
	primary, filelists, other := Documents(fragments)
	for name, got := range map[string][]byte{"primary": primary, "filelists": filelists, "other": other} {
		want, err := os.ReadFile("testdata/createrepo-" + name + ".xml")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs from createrepo_c:\n%s", name, got)
		}
	}
}

func TestInspectRefusesDamagedPackages(t *testing.T) {
	raw, err := os.ReadFile("testdata/cratectl-base-1.0-1.noarch.rpm")
	if err != nil {
		t.Fatal(err)
	}
	for name, damaged := range map[string][]byte{
		"empty":     nil,
		"lead":      append([]byte{0, 1, 2, 3}, raw[4:]...),
		"truncated": raw[:200],
		"header":    append(append(append([]byte{}, raw[:96]...), 0, 0, 0, 0), raw[100:]...),
	} {
		if _, err := Inspect(bytes.NewReader(damaged), int64(len(damaged))); !errors.Is(err, ErrPackage) {
			t.Fatal(name, err)
		}
	}
}

func TestLocations(t *testing.T) {
	for path, want := range map[string]bool{"Packages/c/cratectl-base-1.0-1.noarch.rpm": true, "Packages/C/Cratectl-1-1.x86_64.rpm": false,
		"Packages/b/cratectl-base-1.0-1.noarch.rpm": false, "Packages/c/../x.rpm": false, "repodata/repomd.xml": false, "Packages/c/c.txt": false} {
		if ValidLocation(path) != want {
			t.Fatal(path)
		}
	}
	if (Package{Name: "Cratectl", Version: "1", Release: "1", Arch: "x86_64"}).Location() != "Packages/c/Cratectl-1-1.x86_64.rpm" {
		t.Fatal("location")
	}
}

func TestParseRepomd(t *testing.T) {
	raw := Repomd(7, []Data{{Type: "primary", Checksum: "aa", OpenChecksum: "bb", Size: 1, OpenSize: 2}})
	data, err := ParseRepomd(raw)
	if err != nil || len(data) != 1 || data[0] != (RepomdData{Type: "primary", Href: "repodata/aa-primary.xml.gz", ChecksumType: "sha256", Checksum: "aa"}) {
		t.Fatal(data, err)
	}
	for _, bad := range []string{"", "<repomd></repomd>", "<metadata/>", "<repomd><data type='x'>"} {
		if _, err := ParseRepomd([]byte(bad)); err == nil {
			t.Fatal("parsed", bad)
		}
	}
}

func TestFileTimeReadsTheRenderedPublicationTime(t *testing.T) {
	raw, err := os.ReadFile("testdata/cratectl-hello-2.1-3.noarch.rpm")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Inspect(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := p.Render(crypt.Digest(raw), int64(len(raw)), 1797381998).FileTime(); !ok || got != 1797381998 {
		t.Fatal(got, ok)
	}
	for _, primary := range []string{"", "  <time file=\"0\" build=\"1\"/>", "  <time file=\"1\" build=\"1\"/>\n  <time file=\"2\" build=\"1\"/>", "<time file=\"5\" build=\"1\"/>"} {
		if got, ok := (Fragments{Primary: primary}).FileTime(); ok {
			t.Fatal("read a time from", primary, got)
		}
	}
}
