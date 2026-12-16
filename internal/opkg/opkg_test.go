// SPDX-License-Identifier: BUSL-1.1
package opkg

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// The fixture was built in OpenWrt 24.10's rootfs as ipkg-build does.
func TestInspect(t *testing.T) {
	raw, err := os.ReadFile("testdata/cratectl-opkg-hello_2.0-r1_all.ipk")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Inspect(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if p.FileName() != "cratectl-opkg-hello_2.0-r1_all.ipk" || !strings.Contains(p.Control, "Depends: cratectl-opkg-base\n") {
		t.Fatal(p)
	}
	entry := p.Entry(10, strings.Repeat("a", 64))
	if !strings.HasSuffix(entry, "Filename: cratectl-opkg-hello_2.0-r1_all.ipk\nSize: 10\nSHA256sum: "+strings.Repeat("a", 64)+"\n\n") {
		t.Fatal(entry)
	}
	got, _ := IndexDigests([]byte(entry + "Package: x\nFilename: x.ipk\n\n"))
	if len(got) != 1 || got["cratectl-opkg-hello_2.0-r1_all.ipk"] != strings.Repeat("a", 64) {
		t.Fatal(got)
	}
	for name, damaged := range map[string][]byte{"empty": nil, "truncated": raw[:100], "garbage": bytes.Repeat([]byte{9}, 200)} {
		if _, err := Inspect(bytes.NewReader(damaged), int64(len(damaged))); !errors.Is(err, ErrPackage) {
			t.Fatal(name, err)
		}
	}
	if _, err := parseControl("Package: x\nVersion: 1\nArchitecture: all\nFilename: ../../etc\n"); err != nil {
		t.Fatal(err)
	} else if p, _ := parseControl("Package: x\nVersion: 1\nArchitecture: all\nFilename: ../../etc\n"); strings.Contains(p.Control, "Filename") {
		t.Fatal("a package supplied an index field")
	}
}

func TestSignatureShape(t *testing.T) {
	good := "untrusted comment: signed by key d14dbaaad78c0e24\nRWTRTbqq14wOJA7mS1oNoatF0OfjRdO8cTs72MGChZsNbcNihRCiCPD3wdVQOsCf9Igh77ecJgJ5iOvVtQBWZzv3gWJaXTWdvQo=\n"
	if !ValidSignature([]byte(good)) {
		t.Fatal("usign signature refused")
	}
	for _, bad := range []string{"", "RWT\n", "untrusted comment: x\nnot base64!\n", strings.Repeat("a", 2000)} {
		if ValidSignature([]byte(bad)) {
			t.Fatal("accepted", bad)
		}
	}
	if !ValidFileName("a_1_all.ipk") || ValidFileName("../a.ipk") || ValidFileName("a.deb") {
		t.Fatal("file names")
	}
}
