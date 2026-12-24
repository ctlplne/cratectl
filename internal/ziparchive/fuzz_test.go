// SPDX-License-Identifier: BUSL-1.1
package ziparchive

import (
	"bytes"
	"io"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	limits := Limits{CompressedBytes: 1 << 20, ExpandedBytes: 1 << 20, DirectoryBytes: 1 << 16, Files: 100}
	admit := func(string, bool, int64) (io.Writer, error) { return io.Discard, nil }
	testarchive.Fuzz(f,
		testarchive.Case{Name: "a/b.txt", Body: "words", Parse: func(t *testing.T, name string, body []byte) {
			raw := testarchive.Zip([2]string{name, string(body)}, [2]string{"c", "x"})
			_, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), limits, admit)
		}},
		testarchive.Case{Body: string(testarchive.Zip([2]string{"a", "b"}, [2]string{"c/", ""})), Parse: func(t *testing.T, name string, body []byte) {
			sized := limits
			sized.AllowSizedLocalZIP64 = true
			_, _ = Inspect(t.Context(), bytes.NewReader(body), int64(len(body)), limits, admit)
			_, _ = Inspect(t.Context(), bytes.NewReader(body), int64(len(body)), sized, admit)
		}})
}
