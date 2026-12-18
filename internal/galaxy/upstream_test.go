// SPDX-License-Identifier: BUSL-1.1
package galaxy

import (
	"strings"
	"testing"
)

func TestParseVersionsPageSkipsNonCanonicalVersions(t *testing.T) {
	page, err := ParseVersionsPage([]byte(`{"meta":{"count":3},"links":{"next":"/x?limit=1"},"data":[{"version":"1.0.0"},{"version":"01.0.0"},{"version":"2.0.0-rc.1","href":"x"}]}`))
	if err != nil || page.Count != 3 || page.Entries != 3 || strings.Join(page.Versions, ",") != "1.0.0,2.0.0-rc.1" {
		t.Fatal(page, err)
	}
	for _, bad := range []string{``, `{}`, `{"meta":{},"data":[]}`, `{"meta":{"count":-1},"data":[]}`, `{"meta":{"count":1}}`,
		`{"meta":{"count":1},"data":[],"data":[]}`, `{"meta":{"count":10001},"data":[]}`} {
		if _, err := ParseVersionsPage([]byte(bad)); err == nil {
			t.Fatal("accepted page", bad)
		}
	}
}

func TestParseVersionDetailBindsIdentityDigestAndDependencies(t *testing.T) {
	sum := strings.Repeat("a", 64)
	raw := `{"namespace":{"name":"demo"},"collection":{"name":"words"},"version":"1.0.0","download_url":"/dl/demo-words-1.0.0.tar.gz",
"artifact":{"filename":"demo-words-1.0.0.tar.gz","sha256":"` + sum + `","size":4096},"metadata":{"dependencies":{"demo.base":">=1.0.0"}}}`
	d, err := ParseVersionDetail([]byte(raw), "demo", "words", "1.0.0")
	if err != nil || d.Digest != sum || d.Size != 4096 || d.URL != "/dl/demo-words-1.0.0.tar.gz" || d.Dependencies["demo.base"] != ">=1.0.0" {
		t.Fatal(d, err)
	}
	if !d.Binds(Collection{Namespace: "demo", Name: "words", Version: "1.0.0", Dependencies: map[string]string{"demo.base": ">=1.0.0"}}) {
		t.Fatal("equal manifest not bound")
	}
	for _, c := range []Collection{{Namespace: "demo", Name: "words", Version: "1.0.0"},
		{Namespace: "demo", Name: "words", Version: "1.0.1", Dependencies: map[string]string{"demo.base": ">=1.0.0"}},
		{Namespace: "demo", Name: "words", Version: "1.0.0", Dependencies: map[string]string{"demo.base": ">=2.0.0"}}} {
		if d.Binds(c) {
			t.Fatal("different manifest bound", c)
		}
	}
	for _, change := range [][2]string{{`"version":"1.0.0"`, `"version":"1.0.1"`}, {sum, strings.Repeat("A", 64)}, {`"size":4096`, `"size":0`},
		{`"filename":"demo-words-1.0.0.tar.gz"`, `"filename":"other.tar.gz"`}, {`"demo.base"`, `"demo"`}, {`"name":"words"}`, `"name":"other"}`},
		{`"download_url":"/dl/demo-words-1.0.0.tar.gz",`, ``}} {
		if _, err := ParseVersionDetail([]byte(strings.Replace(raw, change[0], change[1], 1)), "demo", "words", "1.0.0"); err == nil {
			t.Fatal("accepted detail", change)
		}
	}
}

func TestPinnedPathRoundTrip(t *testing.T) {
	sum := strings.Repeat("b", 64)
	p := PinnedPath("demo", "words", "1.0.0-rc.1", sum)
	namespace, name, version, digest, ok := ParsePinnedPath(p)
	if p != "sha256/"+sum+"/demo-words-1.0.0-rc.1.tar.gz" || !ok || namespace != "demo" || name != "words" || version != "1.0.0-rc.1" || digest != sum {
		t.Fatal(p, namespace, name, version, digest, ok)
	}
	for _, bad := range []string{"sha256/" + sum + "/demo-words.tar.gz", "sha512/" + sum + "/demo-words-1.0.0.tar.gz", "sha256/x/demo-words-1.0.0.tar.gz",
		"x/sha256/" + sum + "/demo-words-1.0.0.tar.gz", "collections/demo-words-1.0.0.tar.gz"} {
		if _, _, _, _, ok := ParsePinnedPath(bad); ok {
			t.Fatal("accepted locator", bad)
		}
	}
}

// A source's detached signatures pass through ParseVersionDetail bounded:
// armored, at most eight, each within the size limit.
func TestParseVersionDetailKeepsBoundedSignatures(t *testing.T) {
	detail := func(signatures string) []byte {
		return []byte(`{"namespace":{"name":"demo"},"collection":{"name":"words"},"version":"1.0.0","download_url":"/download/demo-words-1.0.0.tar.gz",` +
			`"artifact":{"filename":"demo-words-1.0.0.tar.gz","sha256":"` + strings.Repeat("a", 64) + `","size":100},"metadata":{"dependencies":{}},"signatures":` + signatures + `}`)
	}
	armored := `"-----BEGIN PGP SIGNATURE-----\n\nwsBc\n-----END PGP SIGNATURE-----\n"`
	d, err := ParseVersionDetail(detail(`[{"signature":`+armored+`,"pubkey_fingerprint":"ABCD","signing_service":null}]`), "demo", "words", "1.0.0")
	if err != nil || len(d.Signatures) != 1 || d.Signatures[0].Fingerprint != "ABCD" {
		t.Fatal("signature", err, d.Signatures)
	}
	if d, err := ParseVersionDetail(detail(`[]`), "demo", "words", "1.0.0"); err != nil || len(d.Signatures) != 0 {
		t.Fatal("no signatures", err)
	}
	many := strings.Repeat(`{"signature":`+armored+`},`, 9)
	for label, signatures := range map[string]string{
		"not armored": `[{"signature":"plain"}]`,
		"too many":    `[` + strings.TrimSuffix(many, ",") + `]`,
		"too large":   `[{"signature":"-----BEGIN PGP SIGNATURE-----` + strings.Repeat("A", 17<<10) + `"}]`,
	} {
		if _, err := ParseVersionDetail(detail(signatures), "demo", "words", "1.0.0"); err == nil {
			t.Fatal("accepted", label)
		}
	}
}
