// SPDX-License-Identifier: BUSL-1.1
package crypto_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/webauthn"
)

// cbor encodes the small subset a software authenticator needs.
func cbor(v any) []byte {
	head := func(major byte, n int) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 256:
			return []byte{major<<5 | 24, byte(n)}
		default:
			return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
		}
	}
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return head(0, x)
		}
		return head(1, -1-x)
	case []byte:
		return append(head(2, len(x)), x...)
	case string:
		return append(head(3, len(x)), x...)
	case [][2]any:
		out := head(5, len(x))
		for _, kv := range x {
			out = append(append(out, cbor(kv[0])...), cbor(kv[1])...)
		}
		return out
	}
	panic("unsupported")
}

func authData(rpID string, flags byte, count uint32, attested []byte) []byte {
	out := append(crypt.Sum256([]byte(rpID)), flags)
	out = binary.BigEndian.AppendUint32(out, count)
	return append(out, attested...)
}

func clientData(kind string, challenge []byte, origin string) []byte {
	raw, _ := json.Marshal(map[string]any{"type": kind, "challenge": webauthn.Encode(challenge), "origin": origin, "crossOrigin": false})
	return raw
}

func TestPasskeyRegistrationAndAssertionWithSoftwareAuthenticators(t *testing.T) {
	const rp, origin = "localhost", "http://localhost:38443"
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPublic, _ := ec.PublicKey.Bytes()
	edPublic, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]struct {
		cose []byte
		sign func([]byte) []byte
	}{
		"ES256": {cbor([][2]any{{1, 2}, {3, -7}, {-1, 1}, {-2, ecPublic[1:33]}, {-3, ecPublic[33:]}}), func(b []byte) []byte {
			d := sha256.Sum256(b)
			s, _ := ecdsa.SignASN1(rand.Reader, ec, d[:])
			return s
		}},
		"EdDSA": {cbor([][2]any{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(edPublic)}}), func(b []byte) []byte { return ed25519.Sign(edPrivate, b) }},
	}
	for name, k := range keys {
		credential := make([]byte, 32)
		rand.Read(credential)
		attested := append(make([]byte, 16), byte(0), byte(len(credential)))
		attested = append(append(attested, credential...), k.cose...)
		challenge := []byte("registration-challenge-0123456789")
		object := cbor([][2]any{{"fmt", "none"}, {"attStmt", [][2]any{}}, {"authData", authData(rp, 0x45, 0, attested)}})
		if err := webauthn.ClientData(clientData("webauthn.create", challenge, origin), "webauthn.create", challenge, origin); err != nil {
			t.Fatal(name, err)
		}
		parsed, err := webauthn.ParseAttestation(object, rp)
		if err != nil || webauthn.Encode(parsed.CredentialID) != webauthn.Encode(credential) {
			t.Fatal(name, err)
		}
		stored, err := webauthn.ParseKey(parsed.KeyBytes)
		if err != nil {
			t.Fatal(name, err)
		}
		// Authentication.
		challenge = []byte("authentication-challenge-01234567")
		client := clientData("webauthn.get", challenge, origin)
		data := authData(rp, 0x05, 7, nil)
		signature := k.sign(append(append([]byte{}, data...), crypt.Sum256(client)...))
		assertion, err := webauthn.ParseAuthData(data, rp, false)
		if err != nil || assertion.SignCount != 7 {
			t.Fatal(name, err)
		}
		if err := crypt.VerifyCOSE(stored, append(append([]byte{}, data...), crypt.Sum256(client)...), signature); err != nil {
			t.Fatal(name, err)
		}
		// A changed byte, another site, or no user verification fail.
		signature[len(signature)-1] ^= 1
		if crypt.VerifyCOSE(stored, append(append([]byte{}, data...), crypt.Sum256(client)...), signature) == nil {
			t.Fatal(name, "a forged signature verified")
		}
		if _, err := webauthn.ParseAuthData(authData("evil.example", 0x05, 8, nil), rp, false); err == nil {
			t.Fatal(name, "another site's passkey was accepted")
		}
		if _, err := webauthn.ParseAuthData(authData(rp, 0x01, 8, nil), rp, false); err == nil {
			t.Fatal(name, "an unverified user was accepted")
		}
		if webauthn.ClientData(client, "webauthn.get", challenge, "http://evil.example") == nil || webauthn.ClientData(client, "webauthn.create", challenge, origin) == nil ||
			webauthn.ClientData(client, "webauthn.get", []byte("other"), origin) == nil {
			t.Fatal(name, "client data for another origin, ceremony or challenge was accepted")
		}
	}
	// Only "none" attestation is accepted.
	if _, err := webauthn.ParseAttestation(cbor([][2]any{{"fmt", "packed"}, {"attStmt", [][2]any{}}, {"authData", authData(rp, 0x45, 0, nil)}}), rp); err == nil {
		t.Fatal("packed attestation was accepted")
	}
	// A truncated or oversized CBOR item is refused.
	if _, err := webauthn.ParseKey([]byte{0xa5, 0x01}); err == nil {
		t.Fatal("truncated CBOR parsed")
	}
}
