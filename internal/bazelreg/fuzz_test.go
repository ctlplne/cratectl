// SPDX-License-Identifier: BUSL-1.1
package bazelreg

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{"greet", "1.0.0"}
	testarchive.Fuzz(f,
		testarchive.Path(ArchivePath(c), func(p string) (string, bool) { c, ok := ParseArchivePath(p); return ArchivePath(c), ok }),
		testarchive.Path(PatchPath(c, "fix.patch"), func(p string) (string, bool) { c, name, ok := ParsePatchPath(p); return PatchPath(c, name), ok }),
		testarchive.Case{Name: "greet-1.0.0/BUILD.bazel", Body: "module(name = \"greet\", version = \"1.0.0\")\nbazel_dep(name = \"x\", version = \"1\")\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = DeclaredModule(body)
			_, _ = Inspect(t.Context(), bytes.NewReader(testarchive.TarGz([2]string{"greet-1.0.0/MODULE.bazel", string(body)}, [2]string{name, ""})), c)
		}},
		testarchive.Case{Name: "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", Body: `{"url":"https://example.test/a.tar.gz","integrity":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=","patches":{"a.patch":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="},"patch_strip":1}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseSource(body)
			if digest, ok := IntegrityDigest(name); ok {
				rebuilt, valid := Integrity(digest)
				testarchive.Same(t, true, rebuilt, name)
				if !valid {
					t.Fatal("a digest that has no integrity", digest)
				}
			}
		}},
		testarchive.Case{Body: `{"versions":["1.0.0"],"yanked_versions":{"1.0.0":"broken"}}`, Parse: func(t *testing.T, name string, body []byte) { _, _, _ = ParseMetadata(body) }},
		testarchive.Case{Body: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", Parse: func(t *testing.T, name string, body []byte) { _ = InspectPatch(body) }})
}
