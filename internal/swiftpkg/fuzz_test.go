// SPDX-License-Identifier: BUSL-1.1
package swiftpkg

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	id, ok := ParseIdentity("acme", "words")
	if !ok {
		f.Fatal("identity")
	}
	const manifest = "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"words\")\n"
	testarchive.Fuzz(f,
		testarchive.Path(ArchivePath(id, "1.0.0"), func(p string) (string, bool) {
			id, version, ok := ParseArchivePath(p)
			return ArchivePath(id, version), ok
		}),
		testarchive.Case{Name: "words/Package@swift-6.0.swift", Body: manifest, Parse: func(t *testing.T, name string, body []byte) {
			for _, raw := range [][]byte{body, testarchive.Zip([2]string{"words/Package.swift", string(body)}, [2]string{name, string(body)})} {
				_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)))
			}
			_, _, _, _, _ = ManifestSignature(string(body))
		}},
		testarchive.Case{Body: manifest + "// signature: cms-1.0.0;AAAA\n", Parse: func(t *testing.T, name string, body []byte) { _, _, _, _, _ = ManifestSignature(string(body)) }},
		testarchive.Case{Body: `{"author":{"name":"a"},"licenseURL":"https://example.test","repositoryURLs":["https://example.test/a.git"]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseMetadata(body) }})
}
