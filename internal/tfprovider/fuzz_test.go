// SPDX-License-Identifier: BUSL-1.1
package tfprovider

import (
	"bytes"
	"io"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	a := Address{"acme", "words"}
	testarchive.Fuzz(f,
		testarchive.Path(FilePath(a, "1.0.0", ZipName(a, "1.0.0", "linux", "amd64")), func(p string) (string, bool) {
			a, version, file, ok := ParseFilePath(p)
			return FilePath(a, version, file), ok
		}),
		testarchive.Case{Name: "terraform-provider-words_v1.0.0", Body: digest + "  terraform-provider-words_1.0.0_linux_amd64.zip\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _, _ = Role(a, "1.0.0", name)
			_, _ = ParseSums(body)
			for _, raw := range [][]byte{body, testarchive.Zip([2]string{name, string(body)})} {
				_, _ = InspectZip(bytes.NewReader(raw), int64(len(raw)), a)
			}
		}},
		testarchive.Case{Body: `{"version":1,"metadata":{"protocol_versions":["6.0"]}}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseManifest(body) }},
		testarchive.Case{Name: SumsName(a, "1.0.0"), Body: digest + "  a.zip\n", Parse: func(t *testing.T, name string, body []byte) {
			stage := func(_ string, r io.Reader, _ int64) (string, error) {
				_, err := io.Copy(io.Discard, r)
				return digest, err
			}
			for _, raw := range [][]byte{body, testarchive.Tar([2]string{name, string(body)}, [2]string{SignatureName(a, "1.0.0"), "x"})} {
				_, _ = ReadBundle(t.Context(), bytes.NewReader(raw), a, "1.0.0", stage)
			}
		}})
}
