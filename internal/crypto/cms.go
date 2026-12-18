// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

// ErrCMS reports a detached CMS signature that is malformed, uses another
// algorithm, chains to no trusted root for code signing, or does not verify
// over the content.
var ErrCMS = errors.New("CMS signature does not verify under a trusted root")

// MaxCMSBytes bounds one detached signature with its certificate chain.
const MaxCMSBytes = 64 << 10

// maxCMSCertificates bounds the certificates one signature may embed.
const maxCMSCertificates = 8

var (
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)

// CMSSigner names the certificate that made a verified signature.
type CMSSigner struct {
	Subject string
	// Fingerprint is the SHA-256 of the signing certificate, in hex.
	Fingerprint string
}

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	Encapsulated     cmsEncapsulated
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsEncapsulated struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttributes   asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttributes asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// VerifyDetachedCMS verifies a detached CMS SignedData signature (RFC 5652),
// the cms-1.0.0 format Swift package registries carry, over content whose
// SHA-256 digest is given in hex. It accepts exactly one signer using SHA-256
// with ECDSA on P-256, whose certificate is embedded and chains, through any
// embedded intermediates, to one of the PEM roots for code signing at the
// given time. Signed attributes are optional; when present they must name
// id-data and carry the digest. Unsigned attributes are ignored, so a
// timestamp they carry is not trusted.
func VerifyDetachedCMS(signature []byte, contentSHA256 string, roots []string, at time.Time) (CMSSigner, error) {
	digest, err := hex.DecodeString(contentSHA256)
	if err != nil || len(digest) != sha256.Size || len(signature) == 0 || len(signature) > MaxCMSBytes || len(roots) == 0 {
		return CMSSigner{}, ErrCMS
	}
	pool, err := ParseTrustedCertificates(roots)
	if err != nil {
		return CMSSigner{}, ErrCMS
	}
	var info cmsContentInfo
	if rest, err := asn1.Unmarshal(signature, &info); err != nil || len(rest) != 0 || !info.ContentType.Equal(oidSignedData) {
		return CMSSigner{}, ErrCMS
	}
	// The explicit [0] wrapper keeps its tag in the raw value; SignedData is
	// its contents.
	var signed cmsSignedData
	if rest, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil || len(rest) != 0 {
		return CMSSigner{}, ErrCMS
	}
	if signed.Version != 1 && signed.Version != 3 || len(signed.DigestAlgorithms) != 1 || !signed.DigestAlgorithms[0].Algorithm.Equal(oidSHA256) ||
		!signed.Encapsulated.ContentType.Equal(oidData) || len(signed.Encapsulated.Content.FullBytes) != 0 || len(signed.SignerInfos) != 1 ||
		signed.Certificates.Class != asn1.ClassContextSpecific || !signed.Certificates.IsCompound || len(signed.Certificates.Bytes) == 0 {
		return CMSSigner{}, ErrCMS
	}
	certificates, err := x509.ParseCertificates(signed.Certificates.Bytes)
	if err != nil || len(certificates) > maxCMSCertificates {
		return CMSSigner{}, ErrCMS
	}
	signer := signed.SignerInfos[0]
	if !signer.DigestAlgorithm.Algorithm.Equal(oidSHA256) || !signer.SignatureAlgorithm.Algorithm.Equal(oidECDSAWithSHA256) {
		return CMSSigner{}, ErrCMS
	}
	leaf := cmsSignerCertificate(signer, certificates)
	if leaf == nil {
		return CMSSigner{}, ErrCMS
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return CMSSigner{}, ErrCMS
	}
	signedDigest := digest
	if len(signer.SignedAttributes.FullBytes) != 0 {
		if !cmsAttributesBind(signer.SignedAttributes, oidData, digest) {
			return CMSSigner{}, ErrCMS
		}
		// The signature covers the attributes' DER encoding as a SET.
		encoded := append([]byte{0x31}, signer.SignedAttributes.FullBytes[1:]...)
		sum := sha256.Sum256(encoded)
		signedDigest = sum[:]
	}
	if !ecdsa.VerifyASN1(key, signedDigest, signer.Signature) {
		return CMSSigner{}, ErrCMS
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates {
		if certificate != leaf {
			intermediates.AddCert(certificate)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return CMSSigner{}, ErrCMS
	}
	sum := sha256.Sum256(leaf.Raw)
	return CMSSigner{Subject: leaf.Subject.String(), Fingerprint: hex.EncodeToString(sum[:])}, nil
}

// cmsSignerCertificate finds the embedded certificate a signer identifies by
// issuer and serial number (version 1) or subject key identifier (version 3).
func cmsSignerCertificate(signer cmsSignerInfo, certificates []*x509.Certificate) *x509.Certificate {
	switch {
	case signer.Version == 1 && signer.SID.Class == asn1.ClassUniversal && signer.SID.Tag == asn1.TagSequence:
		var id cmsIssuerAndSerial
		if rest, err := asn1.Unmarshal(signer.SID.FullBytes, &id); err != nil || len(rest) != 0 || id.Serial == nil {
			return nil
		}
		for _, certificate := range certificates {
			if bytes.Equal(certificate.RawIssuer, id.Issuer.FullBytes) && certificate.SerialNumber.Cmp(id.Serial) == 0 {
				return certificate
			}
		}
	case signer.Version == 3 && signer.SID.Class == asn1.ClassContextSpecific && signer.SID.Tag == 0 && !signer.SID.IsCompound:
		for _, certificate := range certificates {
			if len(certificate.SubjectKeyId) > 0 && bytes.Equal(certificate.SubjectKeyId, signer.SID.Bytes) {
				return certificate
			}
		}
	}
	return nil
}

// cmsAttributesBind reports whether signed attributes name the content type
// once and carry the content's digest once.
func cmsAttributesBind(raw asn1.RawValue, contentType asn1.ObjectIdentifier, digest []byte) bool {
	if raw.Class != asn1.ClassContextSpecific || raw.Tag != 0 || !raw.IsCompound {
		return false
	}
	rest := raw.Bytes
	contentTypes, digests := 0, 0
	for len(rest) > 0 {
		var attribute cmsAttribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &attribute); err != nil {
			return false
		}
		switch {
		case attribute.Type.Equal(oidContentType):
			var kind asn1.ObjectIdentifier
			if len(attribute.Values) != 1 {
				return false
			}
			if tail, err := asn1.Unmarshal(attribute.Values[0].FullBytes, &kind); err != nil || len(tail) != 0 || !kind.Equal(contentType) {
				return false
			}
			contentTypes++
		case attribute.Type.Equal(oidMessageDigest):
			var sum []byte
			if len(attribute.Values) != 1 {
				return false
			}
			if tail, err := asn1.Unmarshal(attribute.Values[0].FullBytes, &sum); err != nil || len(tail) != 0 || !bytes.Equal(sum, digest) {
				return false
			}
			digests++
		}
	}
	return contentTypes == 1 && digests == 1
}
