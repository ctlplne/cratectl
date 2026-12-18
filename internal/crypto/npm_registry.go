// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
)

// ParseNPMRegistryKey accepts a registry signing key as npm's -/npm/v1/keys
// lists it: base64 DER of an ECDSA P-256 subject public key.
func ParseNPMRegistryKey(key string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(der) > 1024 {
		return nil, errors.New("supply the registry key as base64 DER")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	public, ok := parsed.(*ecdsa.PublicKey)
	if err != nil || !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("npm registry keys are ECDSA P-256")
	}
	return public, nil
}

// VerifyNPMRegistrySignature checks one npm registry signature: an ECDSA
// signature, base64 ASN.1, over "name@version:integrity".
func VerifyNPMRegistrySignature(name, version, integrity, signature, key string) bool {
	public, err := ParseNPMRegistryKey(key)
	if err != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(name + "@" + version + ":" + integrity))
	return ecdsa.VerifyASN1(public, digest[:], raw)
}
