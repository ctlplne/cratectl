// SPDX-License-Identifier: BUSL-1.1
package rubygem

import (
	"bytes"
	"io"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	testarchive.Fuzz(f,
		testarchive.Path(PinnedPath(NameTuple{"words", "1.0.0", "ruby"}, digest), func(p string) (string, bool) {
			tuple, digest, ok := ParsePinnedPath(p)
			return PinnedPath(tuple, digest), ok
		}),
		testarchive.Case{Name: "lib/words.rb", Body: wordsSpec, Parse: func(t *testing.T, name string, body []byte) {
			if spec, err := ParseSpec(body); err == nil {
				_ = Gemspec(spec)
				_ = DependencyList([]Spec{spec})
			}
			raw := gem(t, string(body), []member{{name: "lib/words.rb", body: []byte("x")}})
			_, _, _ = InspectSigned(t.Context(), bytes.NewReader(raw), int64(len(raw)))
		}},
		testarchive.Case{Body: string(testarchive.Tar([2]string{"metadata.gz", "x"})), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = Inspect(t.Context(), bytes.NewReader(body), int64(len(body)))
		}},
		testarchive.Case{Name: "words-1.0.0-x86_64-linux.gem", Body: "---\n1.0.0 base:>= 1.0&< 2|checksum:" + digest + ",ruby:>= 3.0\n", Parse: func(t *testing.T, name string, body []byte) { _ = ArchiveCandidates(name); _, _ = ParseInfo(body, 100) }},
		testarchive.Case{Name: "words", Body: "created_at: 2026-12-24T00:00:00Z\n---\nwords 1.0.0,1.1.0-java 0123456789abcdef0123456789abcdef\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = CheckVersionsIndex(bytes.NewReader(body))
			_ = FilterVersionsIndex(bytes.NewReader(body), io.Discard, true, func(n string) bool { return n != name })
			_ = WithholdVersionsIndex(bytes.NewReader(body), io.Discard, map[string]map[string]bool{name: {"1.0.0": true}})
			_, _ = VersionsSpecs(bytes.NewReader(body), "specs", nil)
		}},
		testarchive.Case{Name: "1.0.0", Body: "1.0.0.pre", Parse: func(t *testing.T, name string, body []byte) {
			if a, b := CompareVersions(name, string(body)), CompareVersions(string(body), name); a != -b {
				t.Fatal("versions do not order both ways", name, string(body), a, b)
			}
		}})
}
