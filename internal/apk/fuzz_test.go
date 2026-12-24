// SPDX-License-Identifier: BUSL-1.1
package apk

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	inspect := func(raw []byte) { _, _ = Inspect(bytes.NewReader(raw), int64(len(raw))) }
	testarchive.Fuzz(f,
		testarchive.Path("noarch/hello-2.0-r1.apk", func(p string) (string, bool) { arch, file, ok := ParsePath(p); return arch + "/" + file, ok }),
		testarchive.Case{Body: "pkgname = hello\npkgver = 2.0-r1\narch = noarch\nsize = 1\ndepend = so:libc.musl-x86_64.so.1\n", Parse: func(t *testing.T, name string, body []byte) {
			inspect(append(testarchive.TarGz([2]string{".PKGINFO", string(body)}), testarchive.TarGz([2]string{name, "x"})...))
		}},
		testarchive.Case{Body: testarchive.Seed(f, "cratectl-apk-hello-2.0-r1.apk"), Parse: func(t *testing.T, name string, body []byte) { inspect(body) }},
		testarchive.Case{Body: "P:a\nV:1-r0\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = IndexChecksums(testarchive.TarGz([2]string{"APKINDEX", string(body)}))
			_, _ = IndexChecksums(body)
			_, _ = SplitSigned(body)
		}})
}
