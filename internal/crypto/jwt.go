// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
)

// MaxJWTBytes bounds a compact JWT presented for workload identity exchange.
const MaxJWTBytes = 16 << 10

// ErrJWT reports a token that is malformed or whose signature does not verify
// under any trusted key.
var ErrJWT = errors.New("token signature does not verify under a trusted key")

// ParseTrustedKey accepts one PEM PUBLIC KEY: RSA of at least 2048 bits,
// ECDSA P-256 or Ed25519.
func ParseTrustedKey(raw string) (any, error) {
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("supply one PEM PUBLIC KEY")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("supply one PEM PUBLIC KEY")
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, errors.New("RSA keys need at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("ECDSA keys must use P-256")
		}
	case ed25519.PublicKey:
	default:
		return nil, errors.New("use an RSA, ECDSA P-256 or Ed25519 public key")
	}
	return key, nil
}

// VerifyJWT verifies a compact JWS signed with RS256, ES256 or EdDSA under one
// of the trusted PEM public keys and returns its claims JSON. It checks only
// the signature; the caller checks issuer, audience, times and claims.
func VerifyJWT(token string, trusted []string) (json.RawMessage, error) {
	if len(token) == 0 || len(token) > MaxJWTBytes {
		return nil, ErrJWT
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrJWT
	}
	decode := base64.RawURLEncoding.Strict()
	header, err := decode.DecodeString(parts[0])
	if err != nil {
		return nil, ErrJWT
	}
	claims, err := decode.DecodeString(parts[1])
	if err != nil {
		return nil, ErrJWT
	}
	signature, err := decode.DecodeString(parts[2])
	if err != nil {
		return nil, ErrJWT
	}
	var h struct {
		Alg  string `json:"alg"`
		Crit []any  `json:"crit"`
	}
	if json.Unmarshal(header, &h) != nil || len(h.Crit) > 0 {
		return nil, ErrJWT
	}
	signed := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(signed)
	for _, raw := range trusted {
		key, err := ParseTrustedKey(raw)
		if err != nil {
			continue
		}
		ok := false
		switch k := key.(type) {
		case *rsa.PublicKey:
			ok = h.Alg == "RS256" && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
		case *ecdsa.PublicKey:
			ok = h.Alg == "ES256" && len(signature) == 64 && ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
		case ed25519.PublicKey:
			ok = (h.Alg == "EdDSA" || h.Alg == "Ed25519") && ed25519.Verify(k, signed, signature)
		}
		if ok {
			if !json.Valid(claims) {
				return nil, ErrJWT
			}
			return claims, nil
		}
	}
	return nil, ErrJWT
}
