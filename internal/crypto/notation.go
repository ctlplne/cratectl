// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
)

// ErrNotation reports a Notary Project signature that is malformed, chains to
// no trusted root, or does not verify.
var ErrNotation = errors.New("notation signature does not verify under a trusted root")

// ParseTrustedCertificates accepts PEM CERTIFICATE blocks.
func ParseTrustedCertificates(raw []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, text := range raw {
		rest := []byte(text)
		found := false
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				return nil, errors.New("supply PEM CERTIFICATE blocks")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, errors.New("supply PEM CERTIFICATE blocks")
			}
			pool.AddCert(cert)
			found = true
		}
		if !found || strings.TrimSpace(string(rest)) != "" {
			return nil, errors.New("supply PEM CERTIFICATE blocks")
		}
	}
	return pool, nil
}

// VerifyNotationJWS verifies a Notary Project JWS signature envelope: the
// x5c chain must reach a trusted root with code-signing usage at the signing
// time, and the signature over the protected header and payload must verify
// under the leaf key. It returns the signed target artifact digest.
func VerifyNotationJWS(envelope []byte, trustedRoots []string) (string, error) {
	if len(envelope) > MaxDSSEBytes {
		return "", ErrNotation
	}
	roots, err := ParseTrustedCertificates(trustedRoots)
	if err != nil {
		return "", ErrNotation
	}
	var jws struct {
		Payload   string `json:"payload"`
		Protected string `json:"protected"`
		Header    struct {
			X5C []string `json:"x5c"`
		} `json:"header"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(envelope, &jws) != nil || len(jws.Header.X5C) == 0 || len(jws.Header.X5C) > 8 {
		return "", ErrNotation
	}
	decode := base64.RawURLEncoding
	protected, err := decode.DecodeString(jws.Protected)
	if err != nil {
		return "", ErrNotation
	}
	payload, err := decode.DecodeString(jws.Payload)
	if err != nil {
		return "", ErrNotation
	}
	signature, err := decode.DecodeString(jws.Signature)
	if err != nil {
		return "", ErrNotation
	}
	var header struct {
		Alg         string   `json:"alg"`
		Crit        []string `json:"crit"`
		Cty         string   `json:"cty"`
		Scheme      string   `json:"io.cncf.notary.signingScheme"`
		SigningTime string   `json:"io.cncf.notary.signingTime"`
		Expiry      string   `json:"io.cncf.notary.expiry"`
	}
	if json.Unmarshal(protected, &header) != nil || header.Cty != "application/vnd.cncf.notary.payload.v1+json" || header.Scheme != "notary.x509" {
		return "", ErrNotation
	}
	known := []string{"io.cncf.notary.signingScheme", "io.cncf.notary.expiry", "io.cncf.notary.authenticSigningTime", "io.cncf.notary.verificationPlugin", "io.cncf.notary.verificationPluginMinVersion"}
	for _, c := range header.Crit {
		if !slices.Contains(known, c) || c == "io.cncf.notary.verificationPlugin" || c == "io.cncf.notary.verificationPluginMinVersion" {
			return "", ErrNotation
		}
	}
	signedAt, err := time.Parse(time.RFC3339, header.SigningTime)
	if err != nil {
		return "", ErrNotation
	}
	if header.Expiry != "" {
		expiry, err := time.Parse(time.RFC3339, header.Expiry)
		if err != nil || !time.Now().Before(expiry) {
			return "", ErrNotation
		}
	}
	certs := make([]*x509.Certificate, 0, len(jws.Header.X5C))
	for _, encoded := range jws.Header.X5C {
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return "", ErrNotation
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return "", ErrNotation
		}
		certs = append(certs, cert)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: signedAt, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return "", ErrNotation
	}
	message := []byte(jws.Protected + "." + jws.Payload)
	var hash crypto.Hash
	switch header.Alg {
	case "PS256", "ES256":
		hash = crypto.SHA256
	case "PS384", "ES384":
		hash = crypto.SHA384
	case "PS512", "ES512":
		hash = crypto.SHA512
	default:
		return "", ErrNotation
	}
	h := hash.New()
	h.Write(message)
	digest := h.Sum(nil)
	ok := false
	switch key := certs[0].PublicKey.(type) {
	case *rsa.PublicKey:
		ok = strings.HasPrefix(header.Alg, "PS") && rsa.VerifyPSS(key, hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case *ecdsa.PublicKey:
		half := (key.Curve.Params().BitSize + 7) / 8
		ok = strings.HasPrefix(header.Alg, "ES") && len(signature) == 2*half && ecdsa.Verify(key, digest, new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:]))
	}
	if !ok {
		return "", ErrNotation
	}
	var body struct {
		TargetArtifact struct {
			Digest string `json:"digest"`
		} `json:"targetArtifact"`
	}
	if json.Unmarshal(payload, &body) != nil || !strings.HasPrefix(body.TargetArtifact.Digest, "sha256:") {
		return "", ErrNotation
	}
	return body.TargetArtifact.Digest, nil
}
