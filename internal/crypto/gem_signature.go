// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"
)

// RubyGems package signatures (ADR 0218). gem build signs each member of a
// .gem other than the signatures (metadata.gz, data.tar.gz and
// checksums.yaml.gz) with the key of the last certificate in the gemspec's
// cert_chain. Each signature covers the member's SHA-256 digest: an RSA or
// ECDSA key signs it hashed again with SHA-256, an Ed25519 key signs it as
// is. gem install -P HighSecurity accepts a gem whose chain, root first,
// links each certificate to the one before it, holds only certificates valid
// at the time, starts at a self-signed root it trusts, and signs every
// member. VerifyGemSignatures applies the same rules, trusting a root when
// one of the given certificates has its subject and public key, as
// RubyGems' trust directory does, so a root re-signed with the same key
// stays trusted.

// ErrGemSignature refuses a gem whose signatures do not verify.
var ErrGemSignature = errors.New("invalid RubyGems signature")

// MaxGemChain bounds a gem's certificate chain.
const MaxGemChain = 8

// GemSigner identifies the certificate that signed a gem.
type GemSigner struct {
	Subject string
	// Fingerprint is the SHA-256 of the signing certificate, in hex.
	Fingerprint string
}

// VerifyGemSignatures checks a gem's signatures at a time: chain is the
// gemspec's cert_chain in PEM, root first; digests and signatures are keyed
// by member, each digest the member's SHA-256; roots are the trusted PEM
// certificates.
func VerifyGemSignatures(chain []string, digests, signatures map[string][]byte, roots []string, at time.Time) (GemSigner, error) {
	if len(chain) == 0 || len(chain) > MaxGemChain || len(digests) == 0 || len(signatures) != len(digests) {
		return GemSigner{}, ErrGemSignature
	}
	certs := make([]*x509.Certificate, 0, len(chain))
	for _, text := range chain {
		block, rest := pem.Decode([]byte(text))
		if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
			return GemSigner{}, ErrGemSignature
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
			return GemSigner{}, ErrGemSignature
		}
		certs = append(certs, cert)
	}
	// RubyGems checks each issuer's signature only: gem cert issues
	// certificates without a CA basic constraint.
	root := certs[0]
	if !bytes.Equal(root.RawIssuer, root.RawSubject) || root.CheckSignature(root.SignatureAlgorithm, root.RawTBSCertificate, root.Signature) != nil {
		return GemSigner{}, ErrGemSignature
	}
	for n := 1; n < len(certs); n++ {
		if !bytes.Equal(certs[n].RawIssuer, certs[n-1].RawSubject) ||
			certs[n-1].CheckSignature(certs[n].SignatureAlgorithm, certs[n].RawTBSCertificate, certs[n].Signature) != nil {
			return GemSigner{}, ErrGemSignature
		}
	}
	trusted, err := parseCertificates(roots)
	if err != nil || !slices.ContainsFunc(trusted, func(t *x509.Certificate) bool {
		return bytes.Equal(t.RawSubject, root.RawSubject) && bytes.Equal(t.RawSubjectPublicKeyInfo, root.RawSubjectPublicKeyInfo)
	}) {
		return GemSigner{}, ErrGemSignature
	}
	signer := certs[len(certs)-1]
	for member, digest := range digests {
		signature, ok := signatures[member]
		if !ok || len(digest) != sha256.Size || !verifyGemMember(signer.PublicKey, digest, signature) {
			return GemSigner{}, ErrGemSignature
		}
	}
	sum := sha256.Sum256(signer.Raw)
	return GemSigner{Subject: signer.Subject.String(), Fingerprint: hex.EncodeToString(sum[:])}, nil
}

func verifyGemMember(key any, digest, signature []byte) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		hashed := sha256.Sum256(digest)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, hashed[:], signature) == nil
	case *ecdsa.PublicKey:
		hashed := sha256.Sum256(digest)
		return ecdsa.VerifyASN1(k, hashed[:], signature)
	case ed25519.PublicKey:
		return ed25519.Verify(k, digest, signature)
	}
	return false
}

// parseCertificates reads PEM certificates, each entry one or more blocks.
func parseCertificates(raw []string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, text := range raw {
		rest := []byte(text)
		found := false
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if block.Type != "CERTIFICATE" || err != nil {
				return nil, ErrGemSignature
			}
			out = append(out, cert)
			found = true
		}
		if !found || strings.TrimSpace(string(rest)) != "" {
			return nil, ErrGemSignature
		}
	}
	return out, nil
}
