// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

func TestOIDCHelpers(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	jwks := `{"keys":[{"kty":"RSA","use":"sig","n":"` + enc.EncodeToString(key.N.Bytes()) + `","e":"` + enc.EncodeToString(big.NewInt(int64(key.E)).Bytes()) + `"},{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}]}`
	keys, err := JWKSPublicKeys([]byte(jwks))
	if err != nil || len(keys) != 1 || !strings.Contains(keys[0], "PUBLIC KEY") {
		t.Fatal(keys, err)
	}
	if _, err := JWKSPublicKeys([]byte(`{"keys":[]}`)); err == nil {
		t.Fatal("empty set accepted")
	}
	// RFC 7636 appendix B.
	if PKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("PKCE challenge")
	}
	s, _ := NewSealer()
	sealed, _ := s.Seal("login", []byte("state"))
	if got, err := s.Open("login", sealed); err != nil || string(got) != "state" {
		t.Fatal("open", err)
	}
	if _, err := s.Open("other", sealed); err == nil {
		t.Fatal("opened for another purpose")
	}
	other, _ := NewSealer()
	if _, err := other.Open("login", sealed); err == nil {
		t.Fatal("opened under another key")
	}
}

// Replicas sharing a pagination secret derive one sign-in sealer, so a
// ceremony may finish on another node; another secret cannot open it.
func TestSignInSealerIsSharedAcrossReplicas(t *testing.T) {
	secret, _ := Token()
	other, _ := Token()
	first, err := ParseCursorKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := ParseCursorKey(secret)
	stranger, _ := ParseCursorKey(other)
	sealed, err := first.SignInSealer().Seal("oidc-login", []byte("state"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := second.SignInSealer().Open("oidc-login", sealed); err != nil || string(raw) != "state" {
		t.Fatal("a replica could not open the ceremony", err)
	}
	if _, err := stranger.SignInSealer().Open("oidc-login", sealed); err == nil {
		t.Fatal("another secret opened the ceremony")
	}
	if _, err := second.SignInSealer().Open("saml-relay", sealed); err == nil {
		t.Fatal("a sealed value opened for another purpose")
	}
}
