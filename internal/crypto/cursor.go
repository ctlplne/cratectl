// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// CursorKey is separate from TLS and credentials. Operators share it across
// replicas and rotate it before 2^32 seals, the GCM random-nonce key-use limit.
type CursorKey struct {
	aead, grant cipher.AEAD
	signIn      *Sealer
}

// Individual endpoints can enforce smaller limits. Global hold positions need
// one 63-byte repository, one separator and a 2,048-byte canonical path.
const cursorPositionLimit = 2112

func ParseCursorKey(secret string) (*CursorKey, error) {
	b, e := base64.RawURLEncoding.Strict().DecodeString(secret)
	if e != nil || len(b) != 32 {
		return nil, errors.New("pagination key must encode 32 random bytes")
	}
	defer clear(b)
	aead, e := randomNonceGCM(b)
	if e != nil {
		return nil, e
	}
	// Download grants use their own key, derived from the same shared secret
	// so every replica can redeem them, and never interchangeable with cursors.
	derived, e := hkdf.Key(sha256.New, b, nil, "cratectl download grant v1", 32)
	if e != nil {
		return nil, e
	}
	defer clear(derived)
	grant, e := randomNonceGCM(derived)
	if e != nil {
		return nil, e
	}
	// Sign-in ceremonies (OIDC, SAML, passkeys) seal their state with a
	// third derived key, so a ceremony may finish on any replica.
	signInKey, e := hkdf.Key(sha256.New, b, nil, "cratectl sign-in v1", 32)
	if e != nil {
		return nil, e
	}
	defer clear(signInKey)
	signIn, e := sealerFromKey(signInKey)
	if e != nil {
		return nil, e
	}
	return &CursorKey{aead: aead, grant: grant, signIn: signIn}, nil
}

func randomNonceGCM(key []byte) (cipher.AEAD, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (k *CursorKey) Seal(scope, position string, before bool) (string, error) {
	if k == nil || len(position) == 0 || len(position) > cursorPositionLimit || len(scope) > 8192 {
		return "", errors.New("invalid pagination position")
	}
	data := append([]byte{0}, []byte(position)...)
	if before {
		data[0] = 1
	}
	return "p1." + base64.RawURLEncoding.EncodeToString(k.aead.Seal(nil, nil, data, []byte(scope))), nil
}
func (k *CursorKey) Open(scope, token string) (string, bool, error) {
	invalid := errors.New("invalid or differently scoped pagination cursor")
	if k == nil || len(token) > 3000 || !strings.HasPrefix(token, "p1.") || len(scope) > 8192 {
		return "", false, invalid
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(token, "p1."))
	if e != nil {
		return "", false, invalid
	}
	data, e := k.aead.Open(nil, nil, b, []byte(scope))
	if e != nil || len(data) < 2 || len(data) > cursorPositionLimit+1 || data[0] > 1 {
		return "", false, invalid
	}
	return string(data[1:]), data[0] == 1, nil
}

// SignInSealer seals sign-in ceremony state with a key every replica that
// shares the pagination secret derives alike.
func (k *CursorKey) SignInSealer() *Sealer {
	if k == nil {
		return nil
	}
	return k.signIn
}
