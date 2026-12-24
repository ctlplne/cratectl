// SPDX-License-Identifier: BUSL-1.1
package skills

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Path(PackagePath("words", "1.0.0"), func(p string) (string, bool) {
			slug, version, ok := ParsePackagePath(p)
			return PackagePath(slug, version), ok
		}),
		testarchive.Case{Name: "notes/a.md", Body: "---\nname: words\ndescription: Say words\nmetadata:\n  a: b\n---\n# Words\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ValidFilePath(name), IsManifest(name)
			_, _ = ParseManifest(body)
			for _, raw := range [][]byte{body, testarchive.Zip([2]string{"SKILL.md", string(body)}, [2]string{"_meta.json", string(body)}, [2]string{name, "x"})} {
				_, _, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)))
				_, _, _, _ = RegistryMeta(t.Context(), bytes.NewReader(raw), int64(len(raw)))
			}
		}},
		testarchive.Case{Name: "_meta.json", Body: `{"slug":"words","version":"1.0.0"}`, Parse: func(t *testing.T, name string, body []byte) {
			raw := testarchive.Zip([2]string{"_meta.json", string(body)}, [2]string{name, "x"})
			_, _, _, _ = RegistryMeta(t.Context(), bytes.NewReader(raw), int64(len(raw)))
		}})
}
