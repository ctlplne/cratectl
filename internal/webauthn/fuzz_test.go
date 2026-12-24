// SPDX-License-Identifier: BUSL-1.1
package webauthn

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Name: "AAECAwQFBgcICQoLDA0ODw", Body: "\xa3cfmtdnonegattStmt\xa0hauthDataX%" + string(make([]byte, 37)), Parse: func(t *testing.T, name string, body []byte) {
			// Base64 has several spellings of some bytes; an ID has one.
			if id, err := CredentialID(name); err == nil {
				again, err := CredentialID(id)
				raw, decodeErr := Decode(name)
				if err != nil || again != id || decodeErr != nil || Encode(raw) != id {
					t.Fatal("a credential ID has no normal form", name, id, again, err)
				}
			}
			_, _ = ParseAttestation(body, "example.test")
		}},
		testarchive.Case{Body: string(make([]byte, 60)), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseAuthData(body, "example.test", true)
			_, _ = ParseAuthData(body, "example.test", false)
		}},
		testarchive.Case{Body: "\xa5\x01\x02\x03& \x01!X \x00\"X \x00", Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseKey(body) }},
		testarchive.Case{Name: "https://example.test", Body: `{"type":"webauthn.get","challenge":"AAECAw","origin":"https://example.test"}`, Parse: func(t *testing.T, name string, body []byte) {
			_ = ClientData(body, "webauthn.get", []byte{0, 1, 2, 3}, name)
		}})
}
