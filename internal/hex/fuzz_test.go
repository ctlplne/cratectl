// SPDX-License-Identifier: BUSL-1.1
package hex

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const metadata = "{<<\"name\">>,<<\"greeter\">>}.\n{<<\"version\">>,<<\"1.0.0\">>}.\n"
	registry := func(t *testing.T, name string, body []byte) {
		_, _ = ParsePackage(body)
		_, _ = ParseVersions(body)
		_, _ = ParseNames(body)
		if s, err := DecodeSigned(body); err == nil {
			_, _ = ParsePackage(s.Payload)
			_, _ = ParseVersions(s.Payload)
			_, _ = ParseNames(s.Payload)
		}
	}
	testarchive.Fuzz(f,
		testarchive.Path(TarballPath("greeter", "1.0.0"), func(p string) (string, bool) {
			kind, name, version, ok := Kind(p)
			return TarballPath(name, version), ok && kind == "tarball"
		}),
		testarchive.Case{Name: "max-age=60, must-revalidate", Body: metadata, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = Freshness(name)
			_, _, _, _ = ProxyKind(name)
			_, _, _ = InspectTarball(testarchive.Tar([2]string{"VERSION", "3"}, [2]string{"CHECKSUM", "AA"}, [2]string{"metadata.config", string(body)}, [2]string{"contents.tar.gz", string(testarchive.TarGz())}))
		}},
		testarchive.Case{Body: testarchive.Seed(f, "tarballs/greeter-0.1.0.tar"), Parse: func(t *testing.T, name string, body []byte) { _, _, _ = InspectTarball(body) }},
		testarchive.Case{Body: testarchive.Seed(f, "packages/greeter"), Parse: registry},
		testarchive.Case{Body: testarchive.Seed(f, "versions"), Parse: registry},
		testarchive.Case{Body: testarchive.Seed(f, "names"), Parse: registry})
}
