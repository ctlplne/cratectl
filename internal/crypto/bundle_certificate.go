// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// ErrBundleCertificate reports a Sigstore bundle whose certificate does not
// chain to a trusted root for code signing, names none of the required
// identities, or whose signature does not verify under it.
var ErrBundleCertificate = errors.New("bundle certificate is not trusted for this signature")

// MaxBundleCertificates bounds the certificates one bundle may carry.
const MaxBundleCertificates = 8

type bundleCertificate struct {
	RawBytes string `json:"rawBytes"`
}

// VerifyBundleCertificate verifies, offline, a Sigstore bundle signed with a
// certificate rather than a bare key (private PKI). The bundle's leaf
// certificate must chain to one of roots for code signing at time at,
// through any intermediates the bundle carries. When identities are named,
// the leaf must carry one of them as an email or URI subject alternative
// name. The bundle's DSSE envelope must then verify under the leaf's key and
// carry an in-toto statement naming the subject SHA-256. It returns the
// statement and the identity that matched ("" when none was required).
func VerifyBundleCertificate(bundle []byte, roots []string, identities []string, subjectSHA256 string, at time.Time) (InTotoStatement, string, error) {
	var statement InTotoStatement
	pool, err := ParseTrustedCertificates(roots)
	if err != nil || len(roots) == 0 || len(bundle) > MaxDSSEBytes {
		return statement, "", ErrBundleCertificate
	}
	var b struct {
		VerificationMaterial struct {
			Certificate *bundleCertificate `json:"certificate"`
			Chain       *struct {
				Certificates []bundleCertificate `json:"certificates"`
			} `json:"x509CertificateChain"`
		} `json:"verificationMaterial"`
		DSSEEnvelope *DSSEEnvelope `json:"dsseEnvelope"`
	}
	if json.Unmarshal(bundle, &b) != nil || b.DSSEEnvelope == nil {
		return statement, "", ErrBundleCertificate
	}
	var raw []bundleCertificate
	switch {
	case b.VerificationMaterial.Certificate != nil:
		raw = []bundleCertificate{*b.VerificationMaterial.Certificate}
	case b.VerificationMaterial.Chain != nil:
		raw = b.VerificationMaterial.Chain.Certificates
	}
	if len(raw) == 0 || len(raw) > MaxBundleCertificates {
		return statement, "", ErrBundleCertificate
	}
	certificates := make([]*x509.Certificate, 0, len(raw))
	for _, c := range raw {
		der, err := base64.StdEncoding.DecodeString(c.RawBytes)
		if err != nil {
			return statement, "", ErrBundleCertificate
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return statement, "", ErrBundleCertificate
		}
		certificates = append(certificates, certificate)
	}
	leaf, identity, err := codeSigningLeaf(certificates, pool, identities, at)
	if err != nil {
		return statement, "", err
	}
	payload, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil || b.DSSEEnvelope.PayloadType != "application/vnd.in-toto+json" || len(b.DSSEEnvelope.Signatures) == 0 || len(b.DSSEEnvelope.Signatures) > 16 {
		return statement, "", ErrBundleCertificate
	}
	pae, verified := dssePAE(b.DSSEEnvelope.PayloadType, payload), false
	for _, s := range b.DSSEEnvelope.Signatures {
		signature, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && verifyWithKey(leaf.PublicKey, pae, signature) {
			verified = true
			break
		}
	}
	if !verified || json.Unmarshal(payload, &statement) != nil || statement.PredicateType == "" {
		return statement, "", ErrBundleCertificate
	}
	for _, s := range statement.Subject {
		if s.Digest["sha256"] == subjectSHA256 {
			return statement, identity, nil
		}
	}
	return statement, "", ErrBundleCertificate
}

// codeSigningLeaf checks that certificates[0] chains to pool for code signing
// at time at, through the rest, and when identities are named carries one of
// them as an email or URI subject alternative name, which it returns.
func codeSigningLeaf(certificates []*x509.Certificate, pool *x509.CertPool, identities []string, at time.Time) (*x509.Certificate, string, error) {
	if len(certificates) == 0 || len(certificates) > MaxBundleCertificates {
		return nil, "", ErrBundleCertificate
	}
	leaf, intermediates := certificates[0], x509.NewCertPool()
	for _, c := range certificates[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		return nil, "", ErrBundleCertificate
	}
	if len(identities) == 0 {
		return leaf, "", nil
	}
	names := slices.Clone(leaf.EmailAddresses)
	for _, u := range leaf.URIs {
		names = append(names, u.String())
	}
	for _, name := range names {
		if slices.Contains(identities, name) {
			return leaf, name, nil
		}
	}
	return nil, "", ErrBundleCertificate
}
