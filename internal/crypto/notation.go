// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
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
// time, through certificates no revocation list refuses (notationRevoked),
// and the signature over the protected header and payload must verify under
// the leaf key. With timestamp roots, the envelope must carry an RFC 3161
// time-stamp token over its signature from an authority under one of them,
// and the chain is checked at the token's time instead of the signing time
// the signer claims (notationTime). It returns the signed target artifact
// digest.
func VerifyNotationJWS(envelope []byte, trustedRoots, revocationLists, timestampRoots []string) (string, error) {
	if len(envelope) > MaxDSSEBytes {
		return "", ErrNotation
	}
	roots, err := ParseTrustedCertificates(trustedRoots)
	if err != nil {
		return "", ErrNotation
	}
	lists, err := ParseRevocationLists(revocationLists)
	if err != nil {
		return "", ErrNotation
	}
	var jws struct {
		Payload   string `json:"payload"`
		Protected string `json:"protected"`
		Header    struct {
			X5C       []string `json:"x5c"`
			Timestamp []byte   `json:"io.cncf.notary.timestampSignature"`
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
	at, err := notationTime(signedAt, jws.Header.Timestamp, signature, timestampRoots)
	if err != nil || !notationChains(certs, roots, at, lists) || !notationSignature(certs[0], header.Alg, []byte(jws.Protected+"."+jws.Payload), signature) {
		return "", ErrNotation
	}
	return notationTarget(payload)
}

// notationTime is the time a Notary Project signature's chain is checked at:
// the signing time the signer claims, or, when timestamp roots are given,
// the time of the envelope's RFC 3161 time-stamp token over the signature,
// which must come from an authority under one of them (ADR 0213).
func notationTime(signedAt time.Time, token, signature []byte, timestampRoots []string) (time.Time, error) {
	if len(timestampRoots) == 0 {
		return signedAt, nil
	}
	if len(token) == 0 {
		return time.Time{}, ErrNotation
	}
	return VerifyRFC3161Timestamp(token, signature, timestampRoots)
}

// notationSignature verifies a signature over message under a leaf
// certificate's key: RSA-PSS with a salt as long as the digest for the PS
// algorithms, and ECDSA's raw r and s for the ES ones.
func notationSignature(leaf *x509.Certificate, alg string, message, signature []byte) bool {
	hash, ok := notationHash(alg)
	if !ok {
		return false
	}
	h := hash.New()
	h.Write(message)
	digest := h.Sum(nil)
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(alg, "PS") && rsa.VerifyPSS(key, hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case *ecdsa.PublicKey:
		half := (key.Curve.Params().BitSize + 7) / 8
		return strings.HasPrefix(alg, "ES") && len(signature) == 2*half && ecdsa.Verify(key, digest, new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:]))
	}
	return false
}

// notationTarget reads the signed target artifact digest of a Notary
// Project payload.
func notationTarget(payload []byte) (string, error) {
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

// MaxRevocationListBytes bounds one PEM certificate revocation list.
const MaxRevocationListBytes = 1 << 20

// ParseRevocationLists accepts PEM X509 CRL blocks, at most one per string.
func ParseRevocationLists(raw []string) ([]*x509.RevocationList, error) {
	lists := make([]*x509.RevocationList, 0, len(raw))
	for _, text := range raw {
		block, rest := pem.Decode([]byte(text))
		if len(text) > MaxRevocationListBytes || block == nil || block.Type != "X509 CRL" || strings.TrimSpace(string(rest)) != "" {
			return nil, errors.New("supply one PEM X509 CRL block per list")
		}
		list, err := x509.ParseRevocationList(block.Bytes)
		if err != nil {
			return nil, errors.New("supply one PEM X509 CRL block per list")
		}
		lists = append(lists, list)
	}
	return lists, nil
}

// notationRevoked checks a verified chain, leaf first and root last,
// against revocation lists. A list applies to a certificate when its issuer
// issued it and signed the list. A certificate listed by any list that
// applies is revoked, and one whose applicable lists have all passed their
// next update cannot be checked; either refuses the signature, whatever the
// revocation time, since the Notary Project's notary.x509 scheme has no
// trusted time to set it against. A certificate no list applies to is not
// checked, nor is the root.
func notationRevoked(chain []*x509.Certificate, lists []*x509.RevocationList, now time.Time) bool {
	for n := 0; n+1 < len(chain); n++ {
		cert, issuer := chain[n], chain[n+1]
		applicable, current := false, false
		for _, list := range lists {
			if !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.CheckSignatureFrom(issuer) != nil {
				continue
			}
			applicable = true
			if !now.Before(list.ThisUpdate) && (list.NextUpdate.IsZero() || now.Before(list.NextUpdate)) {
				current = true
			}
			for _, entry := range list.RevokedCertificateEntries {
				if entry.SerialNumber != nil && entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
					return true
				}
			}
		}
		if applicable && !current {
			return true
		}
	}
	return false
}
