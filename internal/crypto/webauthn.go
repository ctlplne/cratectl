// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
)

// COSE algorithm identifiers accepted for passkeys (ADR 0143).
const (
	COSEES256 = -7
	COSEEdDSA = -8
	COSERS256 = -257
)

// COSEKey is a parsed COSE_Key (RFC 9052) public key.
type COSEKey struct {
	Kty, Alg, Crv int64
	X, Y, N, E    []byte
}

// Sum256 returns the raw SHA-256 of b.
func Sum256(b []byte) []byte { v := sha256.Sum256(b); return v[:] }

func (k COSEKey) public() (any, error) {
	switch {
	case k.Kty == 2 && k.Alg == COSEES256 && k.Crv == 1 && len(k.X) == 32 && len(k.Y) == 32:
		x, y := new(big.Int).SetBytes(k.X), new(big.Int).SetBytes(k.Y)
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, k.X...), k.Y...))
		if err != nil || key.X.Cmp(x) != 0 || key.Y.Cmp(y) != 0 {
			return nil, errors.New("the P-256 key is not on the curve")
		}
		return key, nil
	case k.Kty == 1 && k.Alg == COSEEdDSA && k.Crv == 6 && len(k.X) == ed25519.PublicKeySize:
		return ed25519.PublicKey(k.X), nil
	case k.Kty == 3 && k.Alg == COSERS256 && len(k.N) >= 256 && len(k.N) <= 512 && len(k.E) > 0 && len(k.E) <= 4:
		e := new(big.Int).SetBytes(k.E)
		if !e.IsInt64() || e.Int64() < 3 || e.Int64()%2 == 0 {
			return nil, errors.New("unusable RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: int(e.Int64())}, nil
	}
	return nil, errors.New("unsupported passkey key: use ES256, EdDSA or RS256")
}

// Check reports whether a key is one passkeys may use.
func (k COSEKey) Check() error {
	_, err := k.public()
	return err
}

// VerifyCOSE verifies a WebAuthn signature over signed with the key.
func VerifyCOSE(k COSEKey, signed, signature []byte) error {
	public, err := k.public()
	if err != nil {
		return err
	}
	digest := sha256.Sum256(signed)
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(key, digest[:], signature) {
			return nil
		}
	case ed25519.PublicKey:
		if ed25519.Verify(key, signed, signature) {
			return nil
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil {
			return nil
		}
	}
	return errors.New("the passkey signature does not verify")
}
