// SPDX-License-Identifier: BUSL-1.1
package hex

import (
	"os"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// testdata holds a registry built by stock `mix hex.registry build` (Hex
// 2.8.0) for a greeter 0.1.0 tarball from `mix hex.build`.
func TestStockRegistryParsesAndVerifies(t *testing.T) {
	key, _ := os.ReadFile("testdata/public_key")
	tarball, _ := os.ReadFile("testdata/tarballs/greeter-0.1.0.tar")
	read := func(path string) Signed {
		raw, err := os.ReadFile("testdata/" + path)
		if err != nil {
			t.Fatal(err)
		}
		s, err := DecodeSigned(raw)
		if err != nil {
			t.Fatal(path, err)
		}
		if err := crypt.VerifyHexSignature(key, s.Payload, s.Signature); err != nil {
			t.Fatal(path, err)
		}
		return s
	}
	p, err := ParsePackage(read("packages/greeter").Payload)
	if err != nil || p.Name != "greeter" || p.Repository != "acme" || len(p.Releases) != 1 || p.Releases[0].Version != "0.1.0" || p.Releases[0].OuterChecksum != crypt.Digest(tarball) {
		t.Fatalf("%+v %v", p, err)
	}
	v, err := ParseVersions(read("versions").Payload)
	if err != nil || v.Repository != "acme" || len(v.Packages["greeter"]) != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	n, err := ParseNames(read("names").Payload)
	if err != nil || n.Repository != "acme" || len(n.Packages) != 1 || n.Packages[0] != "greeter" {
		t.Fatalf("%+v %v", n, err)
	}
	// A changed payload no longer verifies.
	s := read("names")
	s.Payload = append([]byte{}, s.Payload...)
	s.Payload[len(s.Payload)-1] ^= 1
	if crypt.VerifyHexSignature(key, s.Payload, s.Signature) == nil {
		t.Fatal("a changed payload verified")
	}
}

func TestKindClassifiesPaths(t *testing.T) {
	for path, want := range map[string]string{"names": "names", "versions": "versions", "public_key": "public_key", "packages/phoenix_html": "package",
		"tarballs/phoenix_html-4.1.0.tar": "tarball", "tarballs/plug-1.0.0-rc.1.tar": "tarball", "packages/../x": "", "tarballs/x.tar": "", "tarballs/Bad-1.0.0.tar": ""} {
		kind, _, _, ok := Kind(path)
		if kind != want || ok != (want != "") {
			t.Fatal(path, kind, ok)
		}
	}
	if _, name, version, _ := Kind("tarballs/phoenix_html-4.1.0.tar"); name != "phoenix_html" || version != "4.1.0" {
		t.Fatal(name, version)
	}
	if _, err := DecodeSigned([]byte("not gzip")); err == nil {
		t.Fatal("garbage decoded")
	}
}

func TestInspectStockTarball(t *testing.T) {
	raw, _ := os.ReadFile("testdata/tarballs/greeter-0.1.0.tar")
	if name, version, err := InspectTarball(raw); err != nil || name != "greeter" || version != "0.1.0" {
		t.Fatal(name, version, err)
	}
	if _, _, err := InspectTarball([]byte("not a tar")); err == nil {
		t.Fatal("garbage accepted")
	}
}
