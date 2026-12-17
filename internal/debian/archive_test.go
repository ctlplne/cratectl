// SPDX-License-Identifier: BUSL-1.1
package debian

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const exampleControl = `Package: cratectl-example
Version: 2:1.0~rc1-2+b1
Architecture: arm64
Maintainer: cratectl owned fixture
Depends: cratectl-data (>= 1.0),
 cratectl-reserve | cratectl-alternative
Description: Owned package fixture
 The inert data are used for a stock dependency fixture.
 .
 No package program is executed.
`

func debFixture(t *testing.T, stanza string, compressed bool) []byte {
	t.Helper()
	if compressed {
		return debFixtureWith(t, stanza, "gz", nil)
	}
	return debFixtureWith(t, stanza, "", nil)
}

// debFixtureWith builds a package whose control member uses compression
// ("", gz, xz or zst); extra, when set, replaces the control tar bytes
// before compression.
func debFixtureWith(t *testing.T, stanza, compression string, extra []byte) []byte {
	t.Helper()
	var inner bytes.Buffer
	archive := tar.NewWriter(&inner)
	for _, entry := range []struct{ name, body string }{
		{"./control", stanza},
		{"./postinst", "Opaque maintainer data in the archive fixture.\n"},
	} {
		if err := archive.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o644, Size: int64(len(entry.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	control := inner.Bytes()
	if extra != nil {
		control = extra
	}
	name := "control.tar"
	var buffer bytes.Buffer
	switch compression {
	case "gz":
		zip := gzip.NewWriter(&buffer)
		if _, err := zip.Write(control); err != nil || zip.Close() != nil {
			t.Fatal("gzip", err)
		}
	case "xz":
		w, err := xz.NewWriter(&buffer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(control); err != nil || w.Close() != nil {
			t.Fatal("xz", err)
		}
	case "zst":
		w, err := zstd.NewWriter(&buffer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(control); err != nil || w.Close() != nil {
			t.Fatal("zstd", err)
		}
	}
	if compression != "" {
		control, name = buffer.Bytes(), "control.tar."+compression
	}
	var raw bytes.Buffer
	raw.WriteString("!<arch>\n")
	for _, entry := range []struct {
		name string
		data []byte
	}{{"debian-binary", []byte("2.0\n")}, {name, control}, {"data.tar", make([]byte, 1024)}} {
		fmt.Fprintf(&raw, "%-16s%-12d%-6d%-6d%-8d%-10d`\n", entry.name, 0, 0, 0, 644, len(entry.data))
		raw.Write(entry.data)
		if len(entry.data)%2 != 0 {
			raw.WriteByte('\n')
		}
	}
	return raw.Bytes()
}

func TestInspectPreservesDebianControlIdentityAndDependencies(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		archive := debFixture(t, exampleControl, compressed)
		control, err := Inspect(context.Background(), bytes.NewReader(archive), int64(len(archive)))
		if err != nil || control != (Control{Package: "cratectl-example", Version: "2:1.0~rc1-2+b1", Architecture: "arm64", Stanza: exampleControl}) {
			t.Fatal("failed to preserve the bounded binary package control stanza", control, err)
		}
		if _, err := Inspect(context.Background(), bytes.NewReader(archive[:len(archive)-1]), int64(len(archive)-1)); !errors.Is(err, ErrArchive) {
			t.Fatal("accepted a shortened data member", err)
		}
	}
}

func TestControlRejectsAmbiguousIdentityAndIndexFields(t *testing.T) {
	for _, extra := range []string{"package: cratectl-duplicate\n", "Filename: pool/other.deb\n", "SHA256: caller-provided\n", "\nX-Custom: second stanza\n"} {
		if _, err := ParseControl([]byte(exampleControl + extra)); !errors.Is(err, ErrControl) {
			t.Fatal("accepted ambiguous control fields", extra, err)
		}
	}
	for _, version := range []string{"0.1", "1.0+what~1-3", "1:2.0+dfsg-1~bpo12+1", "4:1.2:3-1"} {
		if !ValidVersion(version) {
			t.Fatal("refused a canonical Debian version", version)
		}
	}
	for _, version := range []string{"1.0/2", "not-a-version", "1.0-", "v:2.0", "1.0:2", "1:2-3_4", strings.Repeat("1", 257)} {
		if ValidVersion(version) {
			t.Fatal("accepted an invalid Debian version", version)
		}
	}
}

// dpkg's current default compresses the control member with xz, and zstd is
// common too: both are read within the control member's bounds, and an
// oversized expansion is refused.
func TestInspectReadsXZAndZstdControlMembers(t *testing.T) {
	for _, compression := range []string{"", "gz", "xz", "zst"} {
		archive := debFixtureWith(t, exampleControl, compression, nil)
		control, err := Inspect(context.Background(), bytes.NewReader(archive), int64(len(archive)))
		if err != nil || control.Package != "cratectl-example" || control.Stanza != exampleControl {
			t.Fatal("control member", compression, control, err)
		}
		bomb := debFixtureWith(t, exampleControl, compression, make([]byte, maxControlTarBytes+512))
		if compression != "" {
			if _, err := Inspect(context.Background(), bytes.NewReader(bomb), int64(len(bomb))); !errors.Is(err, ErrArchive) {
				t.Fatal("accepted a control member expanding past its bound", compression, err)
			}
		}
	}
}

// An xz control member's declared dictionary costs memory only as output is
// produced, and one declaring more than 128 MiB is refused: a small member
// cannot make inspection allocate its header's dictionary size.
func TestXZControlDictionaryIsBoundedByOutput(t *testing.T) {
	var inner bytes.Buffer
	archive := tar.NewWriter(&inner)
	archive.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(exampleControl))})
	archive.Write([]byte(exampleControl))
	archive.Close()
	compress := func(dictionary int) []byte {
		var buffer bytes.Buffer
		w, err := xz.WriterConfig{DictCap: dictionary}.NewWriter(&buffer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(inner.Bytes()); err != nil || w.Close() != nil {
			t.Fatal("xz", err)
		}
		return buffer.Bytes()
	}
	member := compress(128 << 20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	out, err := decompressControl(member, "xz")
	runtime.ReadMemStats(&after)
	if err != nil || !bytes.Equal(out, inner.Bytes()) {
		t.Fatal("a 128 MiB dictionary member", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Fatal("decoding allocated the declared dictionary", grew)
	}
	if _, err := decompressControl(compress(256<<20), "xz"); !errors.Is(err, ErrArchive) {
		t.Fatal("accepted a member declaring a 256 MiB dictionary", err)
	}
}
