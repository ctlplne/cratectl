// SPDX-License-Identifier: BUSL-1.1
package vagrant

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"acme", "words", "1.0.0", "virtualbox"}
	testarchive.Fuzz(f,
		testarchive.Path(c.Path(), func(p string) (string, bool) { c, ok := ParsePath(p); return c.Path(), ok }),
		testarchive.Case{Name: "acme/words", Body: `{"provider":"virtualbox"}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = ParseCatalogPath(name)
			for _, raw := range [][]byte{body, testarchive.Tar([2]string{"./metadata.json", string(body)}), testarchive.TarGz([2]string{name, "x"}, [2]string{"metadata.json", string(body)}), testarchive.Zip([2]string{"metadata.json", string(body)})} {
				_ = Inspect(bytes.NewReader(raw), int64(len(raw)), "virtualbox")
			}
		}},
		testarchive.Case{Body: `{"name":"acme/words","versions":[{"version":"1.0.0","providers":[{"name":"virtualbox","url":"https://example.test/a.box","checksum_type":"sha256","checksum":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseUpstreamCatalog(body, "acme", "words") }})
}
