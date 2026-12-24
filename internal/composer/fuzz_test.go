// SPDX-License-Identifier: BUSL-1.1
package composer

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"acme/app", "1.0.0"}
	inspect := func(t *testing.T, raw []byte) { _, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c) }
	testarchive.Fuzz(f,
		testarchive.Path(c.Path(), func(p string) (string, bool) { c, ok := ParseDistribution(p); return c.Path(), ok }),
		testarchive.Case{Name: "src/App.php", Body: `{"name":"acme/app","version":"1.0.0","type":"library","require":{"php":">=8"},"autoload":{"psr-4":{"Acme\\\\":"src/"}}}`, Parse: func(t *testing.T, name string, body []byte) {
			inspect(t, testarchive.Zip([2]string{"composer.json", string(body)}, [2]string{name, "x"}))
		}},
		testarchive.Case{Body: string(testarchive.Zip([2]string{"composer.json", "{}"})), Parse: func(t *testing.T, name string, body []byte) { inspect(t, body) }},
		testarchive.Case{Name: "acme/app", Body: `{"packages":{"acme/app":[{"name":"acme/app","version":"1.0.0","dist":{"type":"zip","url":"https://example.test/a.zip","shasum":""}}]},"minified":"composer/2.0"}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseCatalog(t.Context(), body, name, false, 100, 1<<20)
			_, _ = ParseCatalog(t.Context(), body, "acme/app", true, 100, 1<<20)
		}})
}
