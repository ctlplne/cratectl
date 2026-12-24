// SPDX-License-Identifier: BUSL-1.1
package luarock

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const spec = "package = \"words\"\nversion = \"1.0-1\"\nsource = { url = \"https://example.test/words-1.0.tar.gz\" }\ndependencies = { \"lua >= 5.1\" }\nbuild = { type = \"builtin\", modules = { words = \"words.lua\" } }\n"
	testarchive.Fuzz(f,
		testarchive.Path(FileName("words", "1.0-1", "src"), func(p string) (string, bool) {
			name, version, arch, ok := ParseFileName(p)
			return FileName(name, version, arch), ok
		}),
		testarchive.Case{Name: "words.lua", Body: spec, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseRockspec(body)
			raw := testarchive.Zip([2]string{"words-1.0-1.rockspec", string(body)}, [2]string{name, "x"})
			_ = InspectSourceRock(bytes.NewReader(raw), int64(len(raw)), "words", "1.0-1", body)
			_, _ = RootRockspecs(bytes.NewReader(raw), int64(len(raw)))
		}},
		testarchive.Case{Body: string(testarchive.Zip([2]string{"words-1.0-1.rockspec", spec})), Parse: func(t *testing.T, name string, body []byte) {
			_ = InspectSourceRock(bytes.NewReader(body), int64(len(body)), "words", "1.0-1", []byte(spec))
			_, _ = RootRockspecs(bytes.NewReader(body), int64(len(body)))
		}},
		testarchive.Case{Body: "commands = {}\nmodules = {}\nrepository = {\n  words = {\n    [\"1.0-1\"] = { { arch = \"rockspec\" }, { arch = \"src\" } }\n  }\n}\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseManifest(body, 100)
			_, _, _ = ParseManifestBinaries(body, 100)
		}})
}
