// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	const chart = "apiVersion: v2\nname: words\nversion: 1.0.0\ndependencies:\n  - name: base\n    version: ~1.0\n    repository: https://example.test\n"
	c := Coordinate{"words", "1.0.0"}
	testarchive.Fuzz(f,
		testarchive.Path(c.PinnedPath(digest), func(p string) (string, bool) { c, digest, ok := ParsePinnedPath(p); return c.PinnedPath(digest), ok }),
		testarchive.Case{Name: "words-1.0.0.tgz", Body: chart, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParsePath(name)
			_, _ = ParseProvenancePath(name)
			_, _, _ = ParsePinnedProvenancePath(name)
			_, _ = ParseVersion(name)
			_, _ = ParseManifest(body)
			raw := testarchive.TarGz([2]string{"words/Chart.yaml", string(body)}, [2]string{name, "x"})
			_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
			_, _ = ChartCoordinate(t.Context(), bytes.NewReader(raw), int64(len(raw)))
		}},
		testarchive.Case{Body: string(testarchive.TarGz([2]string{"words/Chart.yaml", chart})), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = Inspect(t.Context(), bytes.NewReader(body), int64(len(body)), c)
		}},
		testarchive.Case{Body: "apiVersion: v1\nentries:\n  words:\n    - name: words\n      version: 1.0.0\n      urls: [words-1.0.0.tgz]\n      digest: " + digest + "\n", Parse: func(t *testing.T, name string, body []byte) { _, _, _ = ParseIndex(t.Context(), body, 100) }},
		testarchive.Case{Body: "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + chart + "\n...\nfiles:\n  words-1.0.0.tgz: sha256:" + digest + "\n-----BEGIN PGP SIGNATURE-----\n\nAA==\n-----END PGP SIGNATURE-----\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseProvenance(body, c)
			_, _ = ProvenanceCoordinate(body)
		}})
}
