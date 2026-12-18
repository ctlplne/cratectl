// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// The vector is stock SwiftPM 6.4 output: `swift package-registry publish
// --dry-run` signing a package with a throwaway P-256 code signing
// certificate (valid 2026-12-18 to 2027-01-17) under its own root. It holds
// the detached signatures of the source archive and of Package.swift, the
// root certificate and the SHA-256 digests of the signed bytes; no key.
func TestVerifyDetachedCMSWithSwiftPMSignatures(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("testdata/swiftpm-cms/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	line := func(name string) string { return strings.TrimSpace(string(read(name))) }
	roots := []string{string(read("root.pem"))}
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for _, signed := range []string{"archive", "manifest"} {
		signer, err := VerifyDetachedCMS(read(signed+".cms"), line(signed+".sha256"), roots, at)
		if err != nil || signer.Fingerprint != line("signer.sha256") || !strings.Contains(signer.Subject, "cratectl test publisher") {
			t.Fatal("stock SwiftPM signature", signed, signer, err)
		}
	}
	other := testCertificate(t, "other root", nil, nil, true, nil)
	for name, check := range map[string]func() error{
		"another digest": func() error {
			_, err := VerifyDetachedCMS(read("archive.cms"), line("manifest.sha256"), roots, at)
			return err
		},
		"another root": func() error {
			_, err := VerifyDetachedCMS(read("archive.cms"), line("archive.sha256"), []string{other.pem}, at)
			return err
		},
		"after expiry": func() error {
			_, err := VerifyDetachedCMS(read("archive.cms"), line("archive.sha256"), roots, at.AddDate(0, 2, 0))
			return err
		},
		"before issue": func() error {
			_, err := VerifyDetachedCMS(read("archive.cms"), line("archive.sha256"), roots, at.AddDate(0, 0, -2))
			return err
		},
	} {
		if !errors.Is(check(), ErrCMS) {
			t.Fatal("accepted", name)
		}
	}
}

type testIssued struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func testCertificate(t *testing.T, name string, parent *testIssued, usages []x509.ExtKeyUsage, ca bool, keyID []byte) testIssued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages, BasicConstraintsValid: true, IsCA: ca, SubjectKeyId: keyID}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	signerCert, signerKey := template, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testIssued{cert: cert, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

type testCMS struct {
	digest     []byte
	signer     testIssued
	chain      []*x509.Certificate
	attributes [][]byte
	byKeyID    bool
	digestOID  asn1.ObjectIdentifier
	signers    int
	attached   []byte
	tamper     bool
}

func marshalRaw(t *testing.T, class, tag int, compound bool, body []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: body})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func marshalValue(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testAttribute(t *testing.T, oid asn1.ObjectIdentifier, value any) []byte {
	return marshalValue(t, struct {
		Type   asn1.ObjectIdentifier
		Values asn1.RawValue
	}{oid, asn1.RawValue{FullBytes: marshalRaw(t, asn1.ClassUniversal, asn1.TagSet, true, marshalValue(t, value))}})
}

// build makes a detached SignedData the way SwiftPM does, with optional
// signed attributes and deliberate defects.
func (c testCMS) build(t *testing.T) []byte {
	t.Helper()
	digestOID := c.digestOID
	if digestOID == nil {
		digestOID = oidSHA256
	}
	var certificates []byte
	for _, certificate := range c.chain {
		certificates = append(certificates, certificate.Raw...)
	}
	var sid []byte
	version := 1
	if c.byKeyID {
		version, sid = 3, marshalRaw(t, asn1.ClassContextSpecific, 0, false, c.signer.cert.SubjectKeyId)
	} else {
		sid = marshalValue(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: c.signer.cert.RawIssuer}, Serial: c.signer.cert.SerialNumber})
	}
	signed := c.digest
	var attributes []byte
	if c.attributes != nil {
		var body []byte
		for _, attribute := range c.attributes {
			body = append(body, attribute...)
		}
		sum := sha256.Sum256(marshalRaw(t, asn1.ClassUniversal, asn1.TagSet, true, body))
		signed, attributes = sum[:], marshalRaw(t, asn1.ClassContextSpecific, 0, true, body)
	}
	signature, err := ecdsa.SignASN1(rand.Reader, c.signer.key, signed)
	if err != nil {
		t.Fatal(err)
	}
	if c.tamper {
		signature[len(signature)-1] ^= 1
	}
	type signerInfo struct {
		Version            int
		SID                asn1.RawValue
		DigestAlgorithm    pkix.AlgorithmIdentifier
		SignedAttributes   asn1.RawValue `asn1:"optional"`
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          []byte
	}
	info := signerInfo{Version: version, SID: asn1.RawValue{FullBytes: sid}, DigestAlgorithm: pkix.AlgorithmIdentifier{Algorithm: digestOID},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA256}, Signature: signature}
	if attributes != nil {
		info.SignedAttributes = asn1.RawValue{FullBytes: attributes}
	}
	signers := max(c.signers, 1)
	var infos []byte
	for range signers {
		infos = append(infos, marshalValue(t, info)...)
	}
	encapsulated := marshalValue(t, oidData)
	if c.attached != nil {
		encapsulated = append(encapsulated, marshalRaw(t, asn1.ClassContextSpecific, 0, true, marshalValue(t, c.attached))...)
	}
	body := marshalValue(t, version)
	body = append(body, marshalRaw(t, asn1.ClassUniversal, asn1.TagSet, true, marshalValue(t, pkix.AlgorithmIdentifier{Algorithm: digestOID}))...)
	body = append(body, marshalRaw(t, asn1.ClassUniversal, asn1.TagSequence, true, encapsulated)...)
	if certificates != nil {
		body = append(body, marshalRaw(t, asn1.ClassContextSpecific, 0, true, certificates)...)
	}
	body = append(body, marshalRaw(t, asn1.ClassUniversal, asn1.TagSet, true, infos)...)
	signedData := marshalRaw(t, asn1.ClassUniversal, asn1.TagSequence, true, body)
	content := append(marshalValue(t, oidSignedData), marshalRaw(t, asn1.ClassContextSpecific, 0, true, signedData)...)
	return marshalRaw(t, asn1.ClassUniversal, asn1.TagSequence, true, content)
}

func TestVerifyDetachedCMS(t *testing.T) {
	codeSigning := []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	root := testCertificate(t, "root", nil, nil, true, nil)
	intermediate := testCertificate(t, "intermediate", &root, nil, true, nil)
	leaf := testCertificate(t, "publisher", &intermediate, codeSigning, false, []byte{1, 2, 3, 4})
	direct := testCertificate(t, "direct publisher", &root, codeSigning, false, nil)
	server := testCertificate(t, "server", &root, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, nil)
	content := []byte("package bytes\n")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	roots := []string{root.pem}
	attributes := [][]byte{testAttribute(t, oidContentType, oidData), testAttribute(t, oidMessageDigest, sum[:])}
	chain := []*x509.Certificate{leaf.cert, intermediate.cert, root.cert}
	now := time.Now()

	for name, c := range map[string]testCMS{
		"no signed attributes":   {digest: sum[:], signer: leaf, chain: chain},
		"signed attributes":      {digest: sum[:], signer: leaf, chain: chain, attributes: attributes},
		"subject key identifier": {digest: sum[:], signer: leaf, chain: chain, byKeyID: true},
		"leaf under the root":    {digest: sum[:], signer: direct, chain: []*x509.Certificate{direct.cert}},
	} {
		signer, err := VerifyDetachedCMS(c.build(t), digest, roots, now)
		want := sha256.Sum256(c.signer.cert.Raw)
		if err != nil || signer.Fingerprint != hex.EncodeToString(want[:]) || signer.Subject != c.signer.cert.Subject.String() {
			t.Fatal(name, signer, err)
		}
	}

	other := sha256.Sum256([]byte("other bytes"))
	for name, c := range map[string]testCMS{
		"tampered signature":       {digest: sum[:], signer: leaf, chain: chain, tamper: true},
		"other content":            {digest: other[:], signer: leaf, chain: chain},
		"attribute digest differs": {digest: sum[:], signer: leaf, chain: chain, attributes: [][]byte{testAttribute(t, oidContentType, oidData), testAttribute(t, oidMessageDigest, other[:])}},
		"attribute type missing":   {digest: sum[:], signer: leaf, chain: chain, attributes: [][]byte{testAttribute(t, oidMessageDigest, sum[:])}},
		"intermediate missing":     {digest: sum[:], signer: leaf, chain: []*x509.Certificate{leaf.cert}},
		"signer missing":           {digest: sum[:], signer: leaf, chain: []*x509.Certificate{intermediate.cert}},
		"no code signing usage":    {digest: sum[:], signer: server, chain: []*x509.Certificate{server.cert}},
		"two signers":              {digest: sum[:], signer: leaf, chain: chain, signers: 2},
		"attached content":         {digest: sum[:], signer: leaf, chain: chain, attached: content},
		"another digest algorithm": {digest: sum[:], signer: leaf, chain: chain, digestOID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}},
		"no certificates":          {digest: sum[:], signer: leaf},
	} {
		if _, err := VerifyDetachedCMS(c.build(t), digest, roots, now); !errors.Is(err, ErrCMS) {
			t.Fatal("accepted", name, err)
		}
	}
	good := testCMS{digest: sum[:], signer: leaf, chain: chain}.build(t)
	unrelated := testCertificate(t, "unrelated root", nil, nil, true, nil)
	// An intermediate may itself be the trust anchor.
	if _, err := VerifyDetachedCMS(good, digest, []string{intermediate.pem}, now); err != nil {
		t.Fatal("an intermediate as trust anchor", err)
	}
	for name, check := range map[string]func() error{
		"no roots": func() error { _, err := VerifyDetachedCMS(good, digest, nil, now); return err },
		"malformed root": func() error {
			_, err := VerifyDetachedCMS(good, digest, []string{"not a certificate"}, now)
			return err
		},
		"untrusted root":  func() error { _, err := VerifyDetachedCMS(good, digest, []string{unrelated.pem}, now); return err },
		"invalid digest":  func() error { _, err := VerifyDetachedCMS(good, "abc", roots, now); return err },
		"trailing bytes":  func() error { _, err := VerifyDetachedCMS(append(good, 0), digest, roots, now); return err },
		"oversized":       func() error { _, err := VerifyDetachedCMS(make([]byte, MaxCMSBytes+1), digest, roots, now); return err },
		"after expiry":    func() error { _, err := VerifyDetachedCMS(good, digest, roots, now.Add(48*time.Hour)); return err },
		"not a signature": func() error { _, err := VerifyDetachedCMS([]byte{0x30, 0}, digest, roots, now); return err },
	} {
		if !errors.Is(check(), ErrCMS) {
			t.Fatal("accepted", name)
		}
	}
}
