//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"
)

// CodeSigningFixture is a publisher's code signing chain for integration
// tests only: stock clients sign packages with it so cratectl can be shown
// verifying publisher signatures. Production builds never sign.
type CodeSigningFixture struct {
	// RootPEM is the root certificate a repository policy trusts.
	RootPEM string
	// RootDER and LeafDER are the chain a client signs with, leaf first.
	RootDER, LeafDER []byte
	// KeyPKCS8 is the leaf's unencrypted PKCS#8 private key in DER.
	KeyPKCS8 []byte
}

// NewCodeSigningFixture issues a P-256 root and a code signing leaf named
// publisher, valid from an hour ago for two days.
func NewCodeSigningFixture(publisher string) (CodeSigningFixture, error) {
	return NewCodeSigningFixtureFor(publisher, "")
}

// NewCodeSigningFixtureFor is NewCodeSigningFixture whose leaf also carries
// email, when given, as its subject alternative name.
func NewCodeSigningFixtureFor(publisher, email string) (CodeSigningFixture, error) {
	issue := func(template, parent *x509.Certificate, key *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) ([]byte, error) {
		serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
		if err != nil {
			return nil, err
		}
		template.SerialNumber, template.NotBefore, template.NotAfter = serial, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour)
		template.BasicConstraintsValid = true
		if parent == nil {
			parent = template
		}
		return x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	rootTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: publisher + " test root"}, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := issue(rootTemplate, nil, rootKey, rootKey)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	leafTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: publisher, Organization: []string{publisher}}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	if email != "" {
		leafTemplate.EmailAddresses = []string{email}
	}
	leafDER, err := issue(leafTemplate, root, leafKey, rootKey)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return CodeSigningFixture{}, err
	}
	return CodeSigningFixture{RootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})), RootDER: rootDER, LeafDER: leafDER, KeyPKCS8: key}, nil
}
