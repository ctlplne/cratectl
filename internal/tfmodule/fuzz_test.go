// SPDX-License-Identifier: BUSL-1.1
package tfmodule

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	a := Address{"acme", "words", "aws"}
	testarchive.Fuzz(f,
		testarchive.Path(ArchivePath(a, "1.0.0"), func(p string) (string, bool) {
			a, version, ok := ParseArchivePath(p)
			return ArchivePath(a, version), ok
		}),
		testarchive.Case{Name: "main.tf", Body: "variable \"a\" {}\n", Parse: func(t *testing.T, name string, body []byte) {
			_ = ValidDirectory(name)
			for _, raw := range [][]byte{body, testarchive.TarGz([2]string{"main.tf", string(body)}, [2]string{name, "x"})} {
				_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)))
				_, _, _ = InspectGitArchive(t.Context(), bytes.NewReader(raw), int64(len(raw)), name)
			}
		}},
		testarchive.Case{Name: "git::https://github.com/acme/words?ref=v1.0.0", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = GitSource([]string{"https://github.com/"}, name)
		}})
}
