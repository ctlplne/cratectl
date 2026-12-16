// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
)

// JWKSPublicKeys converts a JSON Web Key Set's signing keys (RSA, EC P-256
// and Ed25519) to PEM public keys for VerifyJWT.
func JWKSPublicKeys(raw []byte) ([]string, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &set) != nil || len(set.Keys) == 0 || len(set.Keys) > 64 {
		return nil, errors.New("invalid JSON Web Key Set")
	}
	decode := base64.RawURLEncoding
	out := []string{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		var key any
		switch k.Kty {
		case "RSA":
			n, err1 := decode.DecodeString(k.N)
			e, err2 := decode.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(e) > 8 {
				continue
			}
			key = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		case "EC":
			x, err1 := decode.DecodeString(k.X)
			y, err2 := decode.DecodeString(k.Y)
			if err1 != nil || err2 != nil || k.Crv != "P-256" {
				continue
			}
			key = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		case "OKP":
			x, err := decode.DecodeString(k.X)
			if err != nil || k.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
				continue
			}
			key = ed25519.PublicKey(x)
		default:
			continue
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			continue
		}
		encoded := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		if _, err := ParseTrustedKey(encoded); err == nil {
			out = append(out, encoded)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the key set holds no usable signing key")
	}
	return out, nil
}

// PKCEChallenge is the S256 code challenge for a PKCE verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Sealer authenticates and encrypts short state values (login state kept
// in a cookie) under a random key held only by this process.
type Sealer struct{ aead cipher.AEAD }

// NewSealer creates a sealer with a fresh random key.
func NewSealer() (*Sealer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	defer clear(key)
	return sealerFromKey(key)
}

func sealerFromKey(key []byte) (*Sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// Seal encrypts plaintext bound to a purpose string.
func (s *Sealer) Seal(purpose string, plaintext []byte) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plaintext, []byte(purpose))), nil
}

// Open decrypts a sealed value for the same purpose.
func (s *Sealer) Open(purpose, sealed string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < s.aead.NonceSize()+s.aead.Overhead() || len(raw) > 8192 {
		return nil, errors.New("invalid sealed value")
	}
	n := s.aead.NonceSize()
	return s.aead.Open(nil, raw[:n], raw[n:], []byte(purpose))
}
