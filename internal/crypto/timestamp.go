// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	gocrypto "crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

// RFC 3161 time-stamp tokens, as Sigstore bundles carry them to date
// signatures whose Rekor v2 entries record no integrated time. A token is
// CMS SignedData (RFC 5652; see cms.go) over a TSTInfo, which binds the
// hash of the timestamped bytes to the authority's time.

var (
	oidTSTInfo     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidSHA384      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// maxTimestampBytes bounds one time-stamp response.
const maxTimestampBytes = 64 << 10

// timestampResponse is a TimeStampResp: a status and, when granted, the
// token.
type timestampResponse struct {
	Status asn1.RawValue
	Token  asn1.RawValue `asn1:"optional"`
}

type timestampStatus struct {
	Status int
}

// tstInfo is a TSTInfo up to its time; later optional fields are not read.
type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}
	SerialNumber *big.Int
	GenTime      time.Time `asn1:"generalized"`
}

// timestampHash maps a digest algorithm identifier to its hash.
func timestampHash(algorithm asn1.ObjectIdentifier) (gocrypto.Hash, bool) {
	switch {
	case algorithm.Equal(oidSHA256):
		return gocrypto.SHA256, true
	case algorithm.Equal(oidSHA384):
		return gocrypto.SHA384, true
	case algorithm.Equal(oidSHA512):
		return gocrypto.SHA512, true
	}
	return 0, false
}

// digestWith hashes data with SHA-256, SHA-384 or SHA-512.
func digestWith(h gocrypto.Hash, data []byte) []byte {
	switch h {
	case gocrypto.SHA256:
		sum := sha256.Sum256(data)
		return sum[:]
	case gocrypto.SHA384:
		sum := sha512.Sum384(data)
		return sum[:]
	case gocrypto.SHA512:
		sum := sha512.Sum512(data)
		return sum[:]
	}
	return nil
}

// verifyTimestamp verifies one DER time-stamp response (or bare token) over
// message under the root's timestamp authorities and returns its time:
//   - the TSTInfo's message imprint is the hash of message;
//   - the token's one signer signed attributes that name the TSTInfo and
//     carry its digest;
//   - the signer is an authority's signing certificate (the first of its
//     chain, when the chain has more than one) or, for a chain of only its
//     root, a certificate the token embeds;
//   - the signer's extended key usage is critical and only time stamping
//     (RFC 3161 section 2.3), and it chains, at the token's time, to the
//     authority's root, whose validity in the trusted root covers that time.
func (root *SigstoreTrustedRoot) verifyTimestamp(der, message []byte) (time.Time, bool) {
	if len(der) == 0 || len(der) > maxTimestampBytes {
		return time.Time{}, false
	}
	// A response wraps the token in its status; a bare token is the
	// ContentInfo itself.
	token := der
	var response timestampResponse
	if rest, err := asn1.Unmarshal(der, &response); err == nil && len(rest) == 0 && response.Status.Class == asn1.ClassUniversal &&
		response.Status.Tag == asn1.TagSequence {
		var status timestampStatus
		if _, err := asn1.Unmarshal(response.Status.FullBytes, &status); err != nil || status.Status > 1 || status.Status < 0 || len(response.Token.FullBytes) == 0 {
			return time.Time{}, false
		}
		token = response.Token.FullBytes
	}
	var info cmsContentInfo
	if rest, err := asn1.Unmarshal(token, &info); err != nil || len(rest) != 0 || !info.ContentType.Equal(oidSignedData) {
		return time.Time{}, false
	}
	var signed cmsSignedData
	if rest, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil || len(rest) != 0 || !signed.Encapsulated.ContentType.Equal(oidTSTInfo) ||
		len(signed.SignerInfos) != 1 {
		return time.Time{}, false
	}
	// The explicit [0] wrapper keeps its tag in the raw value; the TSTInfo
	// is the octet string inside it.
	var tst []byte
	if rest, err := asn1.Unmarshal(signed.Encapsulated.Content.Bytes, &tst); err != nil || len(rest) != 0 || len(tst) == 0 {
		return time.Time{}, false
	}
	var stamp tstInfo
	if _, err := asn1.Unmarshal(tst, &stamp); err != nil || stamp.Version != 1 {
		return time.Time{}, false
	}
	imprint, ok := timestampHash(stamp.MessageImprint.HashAlgorithm.Algorithm)
	if !ok || !bytes.Equal(digestWith(imprint, message), stamp.MessageImprint.HashedMessage) {
		return time.Time{}, false
	}
	at := stamp.GenTime.UTC()

	signer := signed.SignerInfos[0]
	h, ok := timestampHash(signer.DigestAlgorithm.Algorithm)
	if !ok || len(signer.SignedAttributes.FullBytes) == 0 || !cmsAttributesBind(signer.SignedAttributes, oidTSTInfo, digestWith(h, tst)) {
		return time.Time{}, false
	}
	// The signature covers the attributes' DER encoding as a SET.
	signedDigest := digestWith(h, append([]byte{0x31}, signer.SignedAttributes.FullBytes[1:]...))
	var embedded []*x509.Certificate
	if len(signed.Certificates.Bytes) != 0 {
		var err error
		if embedded, err = x509.ParseCertificates(signed.Certificates.Bytes); err != nil || len(embedded) > maxCMSCertificates {
			return time.Time{}, false
		}
	}
	for _, authority := range root.timestamps {
		if !within(at, authority.start, authority.end) {
			continue
		}
		candidates := embedded
		if authority.leaf != nil {
			candidates = []*x509.Certificate{authority.leaf}
		}
		certificate := cmsSignerCertificate(signer, candidates)
		if certificate == nil || !timestampingOnly(certificate) {
			continue
		}
		intermediates := authority.intermediates.Clone()
		for _, c := range embedded {
			intermediates.AddCert(c)
		}
		if _, err := certificate.Verify(x509.VerifyOptions{Roots: authority.roots, Intermediates: intermediates, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}); err != nil {
			continue
		}
		if verifyTimestampSignature(certificate.PublicKey, h, signedDigest, signer.Signature) {
			return at, true
		}
	}
	return time.Time{}, false
}

// timestampingOnly reports whether a certificate's extended key usage
// extension is critical and names time stamping alone.
func timestampingOnly(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) != 0 {
		return false
	}
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oidExtKeyUsage) {
			return ext.Critical
		}
	}
	return false
}

// verifyTimestampSignature verifies a signer's signature over a digest with
// an ECDSA or RSA key.
func verifyTimestampSignature(key any, h gocrypto.Hash, digest, signature []byte) bool {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, h, digest, signature) == nil || rsa.VerifyPSS(k, h, digest, signature, nil) == nil
	}
	return false
}
