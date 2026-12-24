// SPDX-License-Identifier: BUSL-1.1
package cran

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	c := Coordinate{"words", "1.0-1"}
	const description = "Package: words\nVersion: 1.0-1\nTitle: Words\nDepends: R (>= 4.0)\nImports: utils,\n methods\n"
	testarchive.Fuzz(f,
		testarchive.Path(c.Path(), func(p string) (string, bool) { c, ok := ParsePath(p); return c.Path(), ok }),
		testarchive.Path(PinnedSourcePath(c, digest), func(p string) (string, bool) {
			c, digest, ok := ParsePinnedSourcePath(p)
			return PinnedSourcePath(c, digest), ok
		}),
		testarchive.Case{Name: "bin/windows/contrib/4.6/words_1.0-1.zip", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = ParseBinaryPath(name)
			_, _, _ = ParsePinnedBinaryPath(name)
			_, _ = ParseBinaryChannel(name)
		}},
		testarchive.Case{Name: "words/R/words.R", Body: description, Parse: func(t *testing.T, name string, body []byte) {
			raw := testarchive.TarGz([2]string{"words/DESCRIPTION", string(body)}, [2]string{name, "x"})
			_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
			if channel, ok := ParseBinaryChannel("bin/windows/contrib/4.6"); ok {
				raw = testarchive.Zip([2]string{"words/DESCRIPTION", string(body)}, [2]string{name, "x"})
				_, _, _ = InspectBinary(t.Context(), bytes.NewReader(raw), int64(len(raw)), channel, c)
			}
		}},
		testarchive.Case{Body: description + "MD5sum: 0123456789abcdef0123456789abcdef\n\n", Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseProxyCatalog(t.Context(), body, 100, 1<<20) }},
		testarchive.Case{Name: "1.0-1", Body: "1.0-2", Parse: func(t *testing.T, name string, body []byte) {
			if a, b := CompareVersions(name, string(body)), CompareVersions(string(body), name); a != -b {
				t.Fatal("versions do not order both ways", name, string(body), a, b)
			}
		}})
}
