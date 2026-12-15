// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func publicPEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func compact(header, claims string, sign func([]byte) []byte) string {
	enc := base64.RawURLEncoding
	input := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(claims))
	return input + "." + enc.EncodeToString(sign([]byte(input)))
}

// Each supported algorithm verifies only under its own trusted key; "none",
// algorithm confusion, tampering, weak keys and oversized tokens fail.
func TestVerifyJWTAlgorithmsAndRefusals(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPublic, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	claims := `{"iss":"https://ci.example.test","sub":"repo:acme/app"}`
	rs := compact(`{"alg":"RS256","typ":"JWT"}`, claims, func(in []byte) []byte {
		d := sha256.Sum256(in)
		s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		return s
	})
	es := compact(`{"alg":"ES256"}`, claims, func(in []byte) []byte {
		d := sha256.Sum256(in)
		r, s, _ := ecdsa.Sign(rand.Reader, ecKey, d[:])
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	})
	ed := compact(`{"alg":"EdDSA"}`, claims, func(in []byte) []byte { return ed25519.Sign(edPrivate, in) })
	rsaPEM, ecPEM, edPEM := publicPEM(t, &rsaKey.PublicKey), publicPEM(t, &ecKey.PublicKey), publicPEM(t, edPublic)
	for name, c := range map[string]struct {
		token string
		key   string
	}{"rs256": {rs, rsaPEM}, "es256": {es, ecPEM}, "eddsa": {ed, edPEM}} {
		got, err := VerifyJWT(c.token, []string{edPEM, c.key})
		if err != nil || string(got) != claims {
			t.Fatal(name, err, string(got))
		}
		if _, err := VerifyJWT(c.token, nil); err == nil {
			t.Fatal(name, "verified without keys")
		}
	}
	if _, err := VerifyJWT(rs, []string{ecPEM, edPEM}); err == nil {
		t.Fatal("RS256 verified under the wrong keys")
	}
	parts := strings.Split(rs, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://evil.test"}`)) + "." + parts[2]
	if _, err := VerifyJWT(tampered, []string{rsaPEM}); err == nil {
		t.Fatal("tampered claims verified")
	}
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	if _, err := VerifyJWT(none, []string{rsaPEM, ecPEM, edPEM}); err == nil {
		t.Fatal("alg none verified")
	}
	confused := compact(`{"alg":"ES256"}`, claims, func(in []byte) []byte { return ed25519.Sign(edPrivate, in) })
	if _, err := VerifyJWT(confused, []string{edPEM}); err == nil {
		t.Fatal("algorithm confusion verified")
	}
	if _, err := VerifyJWT(strings.Repeat("a", MaxJWTBytes+1), []string{rsaPEM}); err == nil {
		t.Fatal("oversized token accepted")
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := ParseTrustedKey(publicPEM(t, &weak.PublicKey)); err == nil {
		t.Fatal("a 1024-bit RSA key was trusted")
	}
}
