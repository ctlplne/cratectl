// SPDX-License-Identifier: BUSL-1.1
package galaxy

import (
	"bytes"
	"encoding/json"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	testarchive.Fuzz(f,
		testarchive.Path(ArtifactPath("acme", "words", "1.0.0"), func(p string) (string, bool) { a, b, c, ok := ParseArtifactPath(p); return ArtifactPath(a, b, c), ok }),
		testarchive.Path(FileName("acme", "words", "1.0.0"), func(p string) (string, bool) { a, b, c, ok := ParseFileName(p); return FileName(a, b, c), ok }),
		testarchive.Path(RolePath("acme", "words", "1.0.0"), func(p string) (string, bool) { a, b, c, ok := ParseRolePath(p); return RolePath(a, b, c), ok }),
		testarchive.Path(PinnedPath("acme", "words", "1.0.0", digest), func(p string) (string, bool) { a, b, c, d, ok := ParsePinnedPath(p); return PinnedPath(a, b, c, d), ok }),
		testarchive.Case{Name: "README.md", Body: `{"namespace":"acme","name":"words","version":"1.0.0","authors":["a"],"dependencies":{"acme.base":">=1.0.0"}}`, Parse: func(t *testing.T, name string, body []byte) {
			var info map[string]any
			files, err := json.Marshal(map[string]any{"files": []map[string]any{file(name, "x")}, "format": 1})
			if err == nil && json.Unmarshal(body, &info) == nil {
				manifest, _ := json.Marshal(map[string]any{"collection_info": info, "format": 1, "file_manifest_file": map[string]any{"name": "FILES.json", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": sum(string(files)), "format": 1}})
				_, _ = inspect(testarchive.TarGz([2]string{"MANIFEST.json", string(manifest)}, [2]string{"FILES.json", string(files)}, [2]string{name, "x"}))
			}
			_, _ = inspect(testarchive.TarGz([2]string{"MANIFEST.json", string(body)}, [2]string{"FILES.json", string(body)}))
		}},
		testarchive.Case{Name: "words/tasks/main.yml", Body: "galaxy_info:\n  author: a\n", Parse: func(t *testing.T, name string, body []byte) {
			for _, raw := range [][]byte{body, testarchive.TarGz([2]string{"words/meta/main.yml", string(body)}, [2]string{name, "x"})} {
				_ = InspectRole(t.Context(), bytes.NewReader(raw), int64(len(raw)))
			}
		}},
		testarchive.Case{Body: `{"meta":{"count":1},"links":{"next":null},"data":[{"version":"1.0.0","href":"/x"}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseVersionsPage(body) }},
		testarchive.Case{Body: `{"version":"1.0.0","namespace":{"name":"acme"},"collection":{"name":"words"},"artifact":{"filename":"acme-words-1.0.0.tar.gz","sha256":"` + digest + `","size":1},"download_url":"https://example.test/a","metadata":{"dependencies":{}}}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseVersionDetail(body, "acme", "words", "1.0.0")
		}})
}
