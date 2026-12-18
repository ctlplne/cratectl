// SPDX-License-Identifier: BUSL-1.1
package crypto

// Legacy cosign signatures. Cosign 1 and 2 store an image's signature under
// the tag sha256-DIGEST.sig, as a "simple signing" payload layer whose
// dev.cosignproject.cosign/signature annotation holds the signature over the
// payload, and its attestations under sha256-DIGEST.att, as DSSE envelope
// layers. A layer signed with a certificate also carries it, and its chain,
// in the dev.sigstore.cosign/certificate and /chain annotations.

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"regexp"
	"time"
)

// ErrLegacySignature reports a legacy cosign layer that does not verify.
var ErrLegacySignature = errors.New("legacy cosign signature does not verify")

// MaxSimpleSigningBytes bounds a simple signing payload.
const MaxSimpleSigningBytes = 64 << 10

var manifestDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// LegacySigner is what a legacy cosign layer is checked under: the trusted
// PEM public keys, or, for a layer that carries a certificate, roots and
// identities as for a bundle certificate, at time At.
type LegacySigner struct {
	Keys       []string
	Roots      []string
	Identities []string
	At         time.Time
}

// signer returns the key a layer's signature must verify under: one of the
// trusted keys (its index), or the layer's certificate leaf when it carries
// one that s's roots trust (key index -1, with the identity that matched).
func (s LegacySigner) verify(message []byte, signatureB64, certificatePEM, chainPEM string) (int, string, error) {
	signature, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil || len(signature) == 0 {
		return -1, "", ErrLegacySignature
	}
	for n, raw := range s.Keys {
		if key, err := ParseTrustedKey(raw); err == nil && verifyWithKey(key, message, signature) {
			return n, "", nil
		}
	}
	if certificatePEM == "" || len(s.Roots) == 0 {
		return -1, "", ErrLegacySignature
	}
	pool, err := ParseTrustedCertificates(s.Roots)
	if err != nil {
		return -1, "", ErrLegacySignature
	}
	certificates, err := pemCertificates(certificatePEM + "\n" + chainPEM)
	if err != nil {
		return -1, "", ErrLegacySignature
	}
	leaf, identity, err := codeSigningLeaf(certificates, pool, s.Identities, s.At)
	if err != nil || !verifyWithKey(leaf.PublicKey, message, signature) {
		return -1, "", ErrLegacySignature
	}
	return -1, identity, nil
}

func pemCertificates(text string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(text)
	for len(out) <= MaxBundleCertificates {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, ErrLegacySignature
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrLegacySignature
		}
		out = append(out, certificate)
	}
	if len(out) == 0 || len(out) > MaxBundleCertificates {
		return nil, ErrLegacySignature
	}
	return out, nil
}

// VerifySimpleSigning checks a legacy cosign image signature: the signature
// over the simple signing payload verifies under s, the payload is a cosign
// container image signature, and it names manifest, the digest it signs. It
// returns the key index (-1 for a certificate) and the identity matched.
func VerifySimpleSigning(payload []byte, signatureB64, certificatePEM, chainPEM string, s LegacySigner, manifest string) (int, string, error) {
	if len(payload) > MaxSimpleSigningBytes || !manifestDigest.MatchString(manifest) {
		return -1, "", ErrLegacySignature
	}
	key, identity, err := s.verify(payload, signatureB64, certificatePEM, chainPEM)
	if err != nil {
		return -1, "", err
	}
	var simple struct {
		Critical struct {
			Image struct {
				DockerManifestDigest string `json:"docker-manifest-digest"`
			} `json:"image"`
			Type string `json:"type"`
		} `json:"critical"`
	}
	if json.Unmarshal(payload, &simple) != nil || simple.Critical.Type != "cosign container image signature" || simple.Critical.Image.DockerManifestDigest != manifest {
		return -1, "", ErrLegacySignature
	}
	return key, identity, nil
}

// VerifyEnvelopeStatement checks a legacy cosign attestation layer: a DSSE
// envelope whose signature verifies under s and whose in-toto statement names
// subjectSHA256. It returns the statement, key index and identity matched.
func VerifyEnvelopeStatement(raw []byte, certificatePEM, chainPEM string, s LegacySigner, subjectSHA256 string) (InTotoStatement, int, string, error) {
	var statement InTotoStatement
	var envelope DSSEEnvelope
	if len(raw) > MaxDSSEBytes || json.Unmarshal(raw, &envelope) != nil || envelope.PayloadType != "application/vnd.in-toto+json" || len(envelope.Signatures) == 0 || len(envelope.Signatures) > 16 {
		return statement, -1, "", ErrLegacySignature
	}
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return statement, -1, "", ErrLegacySignature
	}
	pae := dssePAE(envelope.PayloadType, payload)
	key, identity, verified := -1, "", false
	for _, signature := range envelope.Signatures {
		if key, identity, err = s.verify(pae, signature.Sig, certificatePEM, chainPEM); err == nil {
			verified = true
			break
		}
	}
	if !verified || json.Unmarshal(payload, &statement) != nil || statement.PredicateType == "" {
		return statement, -1, "", ErrLegacySignature
	}
	for _, subject := range statement.Subject {
		if subject.Digest["sha256"] == subjectSHA256 {
			return statement, key, identity, nil
		}
	}
	return statement, -1, "", ErrLegacySignature
}
