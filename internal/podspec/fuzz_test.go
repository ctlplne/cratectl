// SPDX-License-Identifier: BUSL-1.1
package podspec

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"Words", "1.0.0"}
	testarchive.Fuzz(f,
		testarchive.Case{Name: c.ArchivePath(), Parse: func(t *testing.T, name string, body []byte) {
			if c, kind, ok := ParsePath(name); ok && name != c.ArchivePath() && name != c.SpecPath() {
				t.Fatal("accepted a second spelling", name, kind)
			}
		}},
		testarchive.Case{Body: `{"name":"Words","version":"1.0.0","summary":"s","source":{"git":"https://github.com/a/words.git","tag":"1.0.0"},"subspecs":[{"name":"Core","dependencies":{"Base":["~> 1.0"]}}]}`, Parse: func(t *testing.T, name string, body []byte) {
			spec, err := CheckSpec(body, c)
			if err != nil {
				return
			}
			if source, ok := spec["source"].(map[string]any); ok {
				_, _ = GitArchiveURL([]string{"https://github.com/"}, source)
			}
			_, _ = Serve(body, c, "https://example.test/a.tar.gz", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
		}},
		testarchive.Case{Name: "Words-1.0.0/Words.h", Body: "x", Parse: func(t *testing.T, name string, body []byte) {
			_ = InspectArchive(t.Context(), bytes.NewReader(testarchive.TarGz([2]string{name, string(body)})))
			_ = InspectArchive(t.Context(), bytes.NewReader(body))
		}})
}
