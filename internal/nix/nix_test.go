// SPDX-License-Identifier: BUSL-1.1
package nix

import (
	"os"
	"strings"
	"testing"
)

// The fixture is the .narinfo stock nix copy (Nix 2.32.4) wrote to a file
// cache, signed with a generated key.
func TestParseNarInfo(t *testing.T) {
	raw, err := os.ReadFile("testdata/nix-copy.narinfo")
	if err != nil {
		t.Fatal(err)
	}
	n, err := ParseNarInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n.HashPart != "ab3li50xq0nl4q5lxdyinb8w8y13my9s" || n.FileSize != 124 || len(n.Signatures) != 1 || len(n.FileSHA256) != 64 {
		t.Fatal(n)
	}
	digest, ok := NarDigest(n.URL)
	if !ok || digest != n.FileSHA256 {
		t.Fatal("nar digest", digest)
	}
	back, _ := DecodeBase32("09kxyd68d2nylk7ims23pj3i09s4nnv9p3dv6iij1q9canv42w6d", 32)
	if EncodeBase32(back) != "09kxyd68d2nylk7ims23pj3i09s4nnv9p3dv6iij1q9canv42w6d" {
		t.Fatal("base32 round trip")
	}
	for name, edit := range map[string][2]string{
		"store path": {"/nix/store/ab3li", "/tmp/ab3li"},
		"file hash":  {"FileHash: sha256:09kx", "FileHash: sha256:19kx"},
		"url":        {"URL: nar/", "URL: ../"},
		"signature":  {"Sig: cratectl-signer:Y8W8", "Sig: cratectl-signer:!!!!"},
	} {
		if _, err := ParseNarInfo([]byte(strings.Replace(string(raw), edit[0], edit[1], 1))); err == nil {
			t.Fatal("accepted damaged", name)
		}
	}
	if _, ok := NarInfoPath("ab3li50xq0nl4q5lxdyinb8w8y13my9s.narinfo"); !ok {
		t.Fatal("narinfo path")
	}
	if _, ok := NarInfoPath("ab3li50xq0nl4q5lxdyinb8w8y13my9e.narinfo"); ok {
		t.Fatal("letter e is not in Nix's alphabet")
	}
}
