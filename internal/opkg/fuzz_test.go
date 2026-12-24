// SPDX-License-Identifier: BUSL-1.1
package opkg

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const control = "Package: words\nVersion: 1.0-1\nArchitecture: all\nDepends: libc\nDescription: words\n more\n"
	inspect := func(raw []byte) { _, _ = Inspect(bytes.NewReader(raw), int64(len(raw))) }
	testarchive.Fuzz(f,
		testarchive.Case{Name: "./postinst", Body: control, Parse: func(t *testing.T, name string, body []byte) {
			_ = ValidFileName(name)
			inspect(testarchive.TarGz([2]string{"./debian-binary", "2.0\n"}, [2]string{"./data.tar.gz", string(testarchive.TarGz())}, [2]string{"./control.tar.gz", string(testarchive.TarGz([2]string{name, "x"}, [2]string{"./control", string(body)}))}))
		}},
		testarchive.Case{Body: testarchive.Seed(f, "cratectl-opkg-hello_2.0-r1_all.ipk"), Parse: func(t *testing.T, name string, body []byte) { inspect(body) }},
		testarchive.Case{Body: control + "Filename: words_1.0-1_all.ipk\nSHA256sum: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\n", Parse: func(t *testing.T, name string, body []byte) { _, _ = IndexDigests(body); _ = ValidSignature(body) }})
}
