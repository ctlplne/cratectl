// SPDX-License-Identifier: BUSL-1.1
package nix

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Name: "0123456789abcdfghijklmnpqrsvwxyz.narinfo", Body: testarchive.Seed(f, "nix-copy.narinfo"), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = NarInfoPath(name)
			_, _ = NarDigest(name)
			_ = ValidReference(name)
			_, _ = ParseNarInfo(body)
		}},
		testarchive.Case{Name: "0000000000000000000000000000000000000000000000000000", Parse: func(t *testing.T, name string, body []byte) {
			if raw, err := DecodeBase32(name, 32); err == nil {
				testarchive.Same(t, true, EncodeBase32(raw), name)
			}
		}})
}
