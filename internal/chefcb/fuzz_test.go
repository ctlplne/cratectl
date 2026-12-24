// SPDX-License-Identifier: BUSL-1.1
package chefcb

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"app", "1.0.0"}
	testarchive.Fuzz(f,
		testarchive.Path(c.ArchivePath(), func(p string) (string, bool) { c, ok := ParseArchivePath(p); return c.ArchivePath(), ok }),
		testarchive.Case{Name: "app/recipes/default.rb", Body: `{"name":"app","version":"1.0.0","dependencies":{"base":">= 1.0"}}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = Check(body, c)
			_, _ = Inspect(t.Context(), bytes.NewReader(testarchive.TarGz([2]string{"app/metadata.json", string(body)}, [2]string{name, "x"})), c)
		}},
		testarchive.Case{Body: string(testarchive.TarGz([2]string{"app/metadata.json", "{}"})), Parse: func(t *testing.T, name string, body []byte) { _, _ = Inspect(t.Context(), bytes.NewReader(body), c) }})
}
