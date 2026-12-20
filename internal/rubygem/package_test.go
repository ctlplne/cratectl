// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// wordsSpec is metadata.gz written by stock gem build (RubyGems 3.0.3).
const wordsSpec = `--- !ruby/object:Gem::Specification
name: words
version: !ruby/object:Gem::Version
  version: 1.0.0
platform: ruby
authors:
- Example
autorequire:
bindir: bin
cert_chain: []
date: 2026-12-03 00:00:00.000000000 Z
dependencies: []
description:
email:
executables: []
extensions: []
extra_rdoc_files: []
files:
- lib/words.rb
homepage:
licenses:
- MIT
metadata:
  source_code_uri: https://example.test/words
post_install_message:
rdoc_options: []
require_paths:
- lib
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '2.3'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
requirements: []
rubygems_version: 3.0.3.1
signing_key:
specification_version: 4
summary: Words
test_files: []
`

// rubyWordsMarshal is Marshal.dump(spec) from the same stock RubyGems.
const rubyWordsMarshal = "BAh1OhdHZW06OlNwZWNpZmljYXRpb24CKwEECFsYSSIMMy4wLjMuMQY6BkVUaQlJIgp3b3JkcwY7AFRVOhFHZW06OlZlcnNpb25bBkkiCjEuMC4wBjsAVEl1OglUaW1lDWCsH8AAAAAABjoJem9uZUkiCFVUQwY7AEZJIgpXb3JkcwY7AFRVOhVHZW06OlJlcXVpcmVtZW50WwZbBlsHSSIHPj0GOwBUVTsGWwZJIggyLjMGOwBUVTsJWwZbBlsHSSIHPj0GOwBUVTsGWwZJIgYwBjsAVEkiCXJ1YnkGOwBUWwBJIgAGOwBUMFsGSSIMRXhhbXBsZQY7AFQwMFRAHlsGSSIITUlUBjsAVHsGSSIUc291cmNlX2NvZGVfdXJpBjsAVEkiH2h0dHBzOi8vZXhhbXBsZS50ZXN0L3dvcmRzBjsAVA=="

const greeterSpec = `--- !ruby/object:Gem::Specification
name: greeter
version: !ruby/object:Gem::Version
  version: 1.1.0.pre
platform: x86_64-linux
authors:
- Example
date: 2026-12-03 00:00:00.000000000 Z
dependencies:
- !ruby/object:Gem::Dependency
  name: words
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - !ruby/object:Gem::Version
        version: '1.0'
    - - ">="
      - !ruby/object:Gem::Version
        version: 1.0.1
  type: :runtime
  prerelease: false
  version_requirements: !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - !ruby/object:Gem::Version
        version: '1.0'
- !ruby/object:Gem::Dependency
  name: rake
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - !ruby/object:Gem::Version
        version: '0'
  type: :development
  prerelease: false
email:
- a@example.test
- b@example.test
licenses: []
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">"
    - !ruby/object:Gem::Version
      version: 1.3.1
rubygems_version: 3.5.22
specification_version: 4
summary: Greets
`

func gz(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(data); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type member struct {
	name string
	body []byte
	kind byte
	link string
}

func tarball(t *testing.T, members ...member) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, m := range members {
		kind := m.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := w.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.body)), Typeflag: kind, Linkname: m.link}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func sha(b []byte) string { h := crypt.SHA256(); h.Write(b); return hex.EncodeToString(h.Sum(nil)) }

func gem(t *testing.T, spec string, data []member, extra ...member) []byte {
	t.Helper()
	metadata := gz(t, []byte(spec))
	inner := gz(t, tarball(t, data...))
	checksums := gz(t, []byte("---\nSHA256:\n  metadata.gz: "+sha(metadata)+"\n  data.tar.gz: "+sha(inner)+"\n"))
	members := append([]member{{name: "metadata.gz", body: metadata}, {name: "data.tar.gz", body: inner}, {name: "checksums.yaml.gz", body: checksums}}, extra...)
	return tarball(t, members...)
}

func inspect(t *testing.T, archive []byte) (Spec, error) {
	t.Helper()
	return Inspect(context.Background(), bytes.NewReader(archive), int64(len(archive)))
}

func TestInspectReadsStockSpecificationAndMarshalsLikeRubyGems(t *testing.T) {
	spec, err := inspect(t, gem(t, wordsSpec, []member{{name: "lib/words.rb", body: []byte("module Words; end\n")}}))
	if err != nil {
		t.Fatal(err)
	}
	if spec.FullName() != "words-1.0.0" || spec.GemPath() != "gems/words-1.0.0.gem" || spec.RequiredRubyVersion.String() != ">= 2.3" ||
		spec.Metadata["source_code_uri"] != "https://example.test/words" || spec.Date.Format("2006-01-02") != "2026-12-03" || len(spec.Email) != 0 {
		t.Fatalf("spec %+v", spec)
	}
	reference, _ := base64.StdEncoding.DecodeString(rubyWordsMarshal)
	// RubyGems links the repeated platform string; the encoder writes it again.
	inner := bytes.Replace(reference[26:], []byte("@\x1e"), []byte("I\"\truby\x06;\x00T"), 1)
	want := append(append(append([]byte{}, reference[:23]...), 2, byte(len(inner)), byte(len(inner)>>8)), inner...)
	if got := Gemspec(spec); !bytes.Equal(got, want) {
		t.Fatalf("gemspec marshal\n got %q\nwant %q", got, want)
	}
	if got := spec.CompactInfoLine("abc"); got != "1.0.0 |checksum:abc,ruby:>= 2.3\n" {
		t.Fatalf("info line %q", got)
	}
}

func TestInspectReadsPlatformDependenciesAndPrerelease(t *testing.T) {
	spec, err := inspect(t, gem(t, greeterSpec, []member{{name: "lib", kind: tar.TypeDir}, {name: "lib/greeter.rb", body: []byte("x")}}, member{name: "metadata.gz.sig", body: []byte("sig")}))
	if err != nil {
		t.Fatal(err)
	}
	if spec.FullName() != "greeter-1.1.0.pre-x86_64-linux" || !Prerelease(spec.Version) || len(spec.Dependencies) != 2 || len(spec.RuntimeDependencies()) != 1 ||
		strings.Join(spec.Email, ",") != "a@example.test,b@example.test" {
		t.Fatalf("spec %+v", spec)
	}
	if got := spec.CompactInfoLine("abc"); got != "1.1.0.pre-x86_64-linux words:~> 1.0&>= 1.0.1|checksum:abc,rubygems:> 1.3.1\n" {
		t.Fatalf("info line %q", got)
	}
	if got := string(DependencyList([]Spec{spec})); !strings.Contains(got, "~> 1.0, >= 1.0.1") || strings.Contains(got, "rake") {
		t.Fatalf("dependency list %q", got)
	}
}

func TestInspectRefusesUnsafeOrInconsistentGems(t *testing.T) {
	data := []member{{name: "lib/a.rb", body: []byte("x")}}
	good := gem(t, wordsSpec, data)
	metadata := gz(t, []byte(wordsSpec))
	inner := gz(t, tarball(t, data...))
	cases := map[string][]byte{
		"script tag":          gem(t, strings.Replace(wordsSpec, "metadata:\n", "metadata: !ruby/object:OpenStruct\n", 1), data),
		"alias":               gem(t, strings.Replace(wordsSpec, "licenses:\n- MIT", "licenses: &l\n- MIT\nhomepage2: *l", 1), data),
		"not a specification": gem(t, strings.Replace(wordsSpec, "--- !ruby/object:Gem::Specification", "---", 1), data),
		"bad name":            gem(t, strings.Replace(wordsSpec, "name: words", "name: ../words", 1), data),
		"bad version":         gem(t, strings.Replace(wordsSpec, "version: 1.0.0", "version: 1.0.0-beta", 1), data),
		"bad operator":        gem(t, strings.Replace(wordsSpec, `- - ">="`, `- - "=~"`, 1), data),
		"escape":              gem(t, wordsSpec, []member{{name: "../evil.rb", body: []byte("x")}}),
		"symlink":             gem(t, wordsSpec, []member{{name: "lib/link", kind: tar.TypeSymlink, link: "/etc/passwd"}}),
		"duplicate data":      gem(t, wordsSpec, []member{{name: "a", body: []byte("1")}, {name: "a", body: []byte("2")}}),
		"unknown member":      gem(t, wordsSpec, data, member{name: "install.sh", body: []byte("x")}),
		"checksum mismatch": tarball(t, member{name: "metadata.gz", body: metadata}, member{name: "data.tar.gz", body: inner},
			member{name: "checksums.yaml.gz", body: gz(t, []byte("---\nSHA256:\n  data.tar.gz: "+strings.Repeat("0", 64)+"\n"))}),
		"no data":   tarball(t, member{name: "metadata.gz", body: metadata}),
		"truncated": good[:700],
	}
	for name, archive := range cases {
		if _, err := inspect(t, archive); !errors.Is(err, ErrPackage) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestVersionsOrderLikeRubyGems(t *testing.T) {
	ordered := []string{"0.9", "1.0.a", "1.0.b1", "1.0", "1.0.1", "1.1", "2", "10.0"}
	for index := 1; index < len(ordered); index++ {
		if CompareVersions(ordered[index-1], ordered[index]) >= 0 || CompareVersions(ordered[index], ordered[index-1]) <= 0 {
			t.Fatalf("%s should sort before %s", ordered[index-1], ordered[index])
		}
	}
	if CompareVersions("1.0", "1.0.0") != 0 || !Prerelease("1.0.rc1") || Prerelease("1.0") || ValidVersion("1..0") || !ValidName("rack-test_2") || ValidName("123") {
		t.Fatal("version rules")
	}
}

func TestMarshalLongMatchesRuby(t *testing.T) {
	cases := map[int]string{0: "\x00", 1: "\x06", 122: "\x7f", -1: "\xfa", -123: "\x80", 123: "\x01\x7b", 255: "\x01\xff", 256: "\x02\x00\x01", -124: "\xff\x84", -256: "\xff\x00", -257: "\xfe\xff\xfe", 65536: "\x03\x00\x00\x01"}
	for value, want := range cases {
		m := newMarshal()
		m.long(value)
		if got := string(m.bytes()[2:]); got != want {
			t.Errorf("%d: got %q want %q", value, got, want)
		}
	}
}

// InspectSigned returns what signature verification needs: the gemspec's
// cert_chain, root first, the SHA-256 of every member but the signatures,
// and each signature by the member it signs.
func TestInspectSignedReturnsChainDigestsAndSignatures(t *testing.T) {
	chained := strings.Replace(wordsSpec, "cert_chain: []\n", "cert_chain:\n- |\n  -----BEGIN CERTIFICATE-----\n  ROOT\n  -----END CERTIFICATE-----\n- |\n  -----BEGIN CERTIFICATE-----\n  SIGNER\n  -----END CERTIFICATE-----\n", 1)
	if chained == wordsSpec {
		t.Fatal("fixture has no cert_chain to replace")
	}
	archive := gem(t, chained, []member{{name: "lib/words.rb", body: []byte("module Words; end\n")}},
		member{name: "metadata.gz.sig", body: []byte("signed metadata")}, member{name: "data.tar.gz.sig", body: []byte("signed data")})
	spec, signed, err := InspectSigned(context.Background(), bytes.NewReader(archive), int64(len(archive)))
	if err != nil || spec.Name != "words" || !signed.IsSigned() {
		t.Fatal(spec, signed, err)
	}
	if len(signed.CertChain) != 2 || !strings.Contains(signed.CertChain[0], "ROOT") || !strings.Contains(signed.CertChain[1], "SIGNER") {
		t.Fatal("chain", signed.CertChain)
	}
	if len(signed.Digests) != 3 || len(signed.Digests["metadata.gz"]) != 32 || signed.Digests["metadata.gz.sig"] != nil ||
		string(signed.Signatures["metadata.gz"]) != "signed metadata" || string(signed.Signatures["data.tar.gz"]) != "signed data" || len(signed.Signatures) != 2 {
		t.Fatal("digests and signatures", signed)
	}
	unsigned := gem(t, wordsSpec, []member{{name: "lib/words.rb", body: []byte("module Words; end\n")}})
	if _, signed, err := InspectSigned(context.Background(), bytes.NewReader(unsigned), int64(len(unsigned))); err != nil || signed.IsSigned() || len(signed.Digests) != 3 {
		t.Fatal("unsigned", signed, err)
	}
}
