// SPDX-License-Identifier: BUSL-1.1
package pubpkg

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	const pubspec = "name: words\nversion: 1.0.0\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  base: ^1.0.0\n"
	testarchive.Fuzz(f,
		testarchive.Path(ArchivePath("words", "1.0.0"), func(p string) (string, bool) {
			name, version, ok := ParseArchivePath(p)
			return ArchivePath(name, version), ok
		}),
		testarchive.Path(PinnedPath("words", "1.0.0", digest), func(p string) (string, bool) {
			name, version, digest, ok := ParsePinnedPath(p)
			return PinnedPath(name, version, digest), ok
		}),
		testarchive.Case{Name: "lib/words.dart", Body: pubspec, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParsePubspec(body)
			for _, raw := range [][]byte{body, testarchive.TarGz([2]string{"pubspec.yaml", string(body)}, [2]string{name, "x"})} {
				_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)))
			}
		}},
		testarchive.Case{Body: `{"name":"words","version":"1.0.0","environment":{"sdk":"^3.0.0"}}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParsePubspecJSON(body) }},
		testarchive.Case{Body: `{"name":"words","latest":{"version":"1.0.0"},"versions":[{"version":"1.0.0","archive_url":"https://example.test/a.tar.gz","archive_sha256":"` + digest + `","pubspec":{"name":"words","version":"1.0.0","environment":{"sdk":"^3.0.0"}}}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseListing(body, "words", 100) }})
}
