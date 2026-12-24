// SPDX-License-Identifier: BUSL-1.1
package debian

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	const control = "Package: words\nVersion: 1:1.0-1\nArchitecture: all\nMaintainer: A <a@example.test>\nDepends: libc6 (>= 2.3),\n base\nDescription: words\n more\n"
	inspect := func(t *testing.T, raw []byte) { _, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw))) }
	testarchive.Fuzz(f,
		testarchive.Case{Name: "pool/w/words/words_1.0-1_all.deb", Body: control, Parse: func(t *testing.T, name string, body []byte) {
			_ = ValidPoolPath(name)
			_, _ = ParseControl(body)
			inspect(t, debFixture(t, string(body), true))
		}},
		testarchive.Case{Body: "!<arch>\ndebian-binary   0           0     0     100644  4         `\n2.0\n", Parse: func(t *testing.T, name string, body []byte) { inspect(t, body) }},
		testarchive.Case{Body: "Origin: x\nSuite: stable\nCodename: stable\nArchitectures: amd64\nComponents: main\nDate: Thu, 24 Dec 2026 00:00:00 UTC\nSHA256:\n e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 main/binary-amd64/Packages\n", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseInRelease(body, nil)
			_, _ = ParseInRelease(body, &Distribution{})
			_, _ = UpstreamDigests(body)
		}})
}
