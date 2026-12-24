// SPDX-License-Identifier: BUSL-1.1
package puppetmod

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"acme", "motd", "1.2.0"}
	testarchive.Fuzz(f,
		testarchive.Path(c.FilePath(), func(p string) (string, bool) { c, ok := ParseFilePath(p); return c.FilePath(), ok }),
		testarchive.Case{Name: "acme-motd-1.2.0/manifests/init.pp", Body: `{"name":"acme-motd","version":"1.2.0","author":"acme","dependencies":[{"name":"puppetlabs/stdlib","version_requirement":">= 4.0.0"}]}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = ParseFullName(name)
			_ = ValidOwnerPrefix(name)
			_, _ = Check(body, c)
			for _, raw := range [][]byte{body, testarchive.TarGz([2]string{"acme-motd-1.2.0/metadata.json", string(body)}, [2]string{name, "x"})} {
				_, _ = Inspect(t.Context(), bytes.NewReader(raw), c)
				_, _, _ = Identify(t.Context(), bytes.NewReader(raw))
			}
		}})
}
