// SPDX-License-Identifier: BUSL-1.1
package conanpkg

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const revision = "0123456789abcdef0123456789abcdef"
	recipe := Reference{"words", "1.0", "_", "_"}
	testarchive.Fuzz(f,
		testarchive.Path(RecipePath(recipe, revision, "conanfile.py"), func(p string) (string, bool) {
			l, ok := ParsePath(p)
			if l.PackageID != "" {
				return PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, l.File), ok
			}
			return RecipePath(l.Reference, l.Revision, l.File), ok
		}),
		testarchive.Case{Name: "words/1.0@acme/stable", Body: "1796347336\nconanfile.py: 5302fb3ba9555d8f631b1b98a034a085\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseReferenceString(name)
			_ = ValidText(body)
			if m, err := ParseManifest(body); err == nil {
				_ = VerifyRecipe(revision, m, body, nil, nil)
				_ = VerifyPackage(revision, m, body, nil)
			}
		}},
		testarchive.Case{Name: "src/words.txt", Body: "[settings]\nos=Linux\n[options]\n", Parse: func(t *testing.T, name string, body []byte) {
			_ = InfoMatchesPackageID(body, name)
			raw := testarchive.TarGz([2]string{name, string(body)})
			_, _ = InspectArchive(t.Context(), bytes.NewReader(raw), int64(len(raw)))
		}},
		testarchive.Case{Body: string(testarchive.TarGz([2]string{"a", "b"})), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = InspectArchive(t.Context(), bytes.NewReader(body), int64(len(body)))
		}})
}
