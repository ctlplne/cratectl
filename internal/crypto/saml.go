// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// SAMLSigningCertificates parses the base64 DER signing certificates an
// identity provider publishes in its metadata (ADR 0144). Expired
// certificates are skipped; at least one must remain.
func SAMLSigningCertificates(encoded []string, now time.Time) ([]*x509.Certificate, error) {
	out := []*x509.Certificate{}
	for _, e := range encoded {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e), ""))
		if err != nil || len(raw) > 16<<10 {
			continue
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || now.After(cert.NotAfter) {
			continue
		}
		out = append(out, cert)
		if len(out) == 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the identity provider publishes no current signing certificate")
	}
	return out, nil
}

// VerifyHexSignature verifies a Hex registry resource's RSA PKCS#1 v1.5
// SHA-512 signature with the repository's PEM public key (ADR 0145).
func VerifyHexSignature(publicKeyPEM, payload, signature []byte) error {
	key, err := HexPublicKey(publicKeyPEM)
	if err != nil {
		return err
	}
	digest := sha512.Sum512(payload)
	if rsa.VerifyPKCS1v15(key, crypto.SHA512, digest[:], signature) != nil {
		return errors.New("the registry signature does not verify with the repository's public key")
	}
	return nil
}

// HexPublicKey parses a Hex repository's PEM RSA public key.
func HexPublicKey(publicKeyPEM []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil || (block.Type != "PUBLIC KEY" && block.Type != "RSA PUBLIC KEY") {
		return nil, errors.New("the public key is not PEM")
	}
	var parsed any
	var err error
	if block.Type == "RSA PUBLIC KEY" {
		parsed, err = x509.ParsePKCS1PublicKey(block.Bytes)
	} else {
		parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("the public key is not an RSA key of at least 2048 bits")
	}
	return key, nil
}
