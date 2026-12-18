// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

type testChain struct {
	rootPEM string
	certs   [][]byte
	key     *ecdsa.PrivateKey
}

// newTestChain issues a root, an intermediate and a leaf with the given
// extended key usage and identities, valid for a day.
func newTestChain(t *testing.T, usage x509.ExtKeyUsage, email string, uri string) testChain {
	t.Helper()
	issue := func(template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		template.SerialNumber, template.NotBefore, template.NotAfter, template.BasicConstraintsValid = serial, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), true
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rootKey, middleKey, leafKey := key(), key(), key()
	rootTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: "test root"}, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER := issue(rootTemplate, nil, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	middleTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: "test intermediate"}, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	middleDER := issue(middleTemplate, root, &middleKey.PublicKey, rootKey)
	middle, _ := x509.ParseCertificate(middleDER)
	leafTemplate := &x509.Certificate{Subject: pkix.Name{CommonName: "release"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if email != "" {
		leafTemplate.EmailAddresses = []string{email}
	}
	if uri != "" {
		u, _ := url.Parse(uri)
		leafTemplate.URIs = []*url.URL{u}
	}
	leafDER := issue(leafTemplate, middle, &leafKey.PublicKey, middleKey)
	return testChain{rootPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})), certs: [][]byte{leafDER, middleDER}, key: leafKey}
}

// bundle signs an in-toto statement about subject as a v0.3 bundle (leaf
// certificate only) or a v0.2 bundle (the whole chain).
func (c testChain) bundle(t *testing.T, subject string, chain bool) []byte {
	t.Helper()
	statement, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://sigstore.dev/cosign/sign/v1",
		"subject": []any{map[string]any{"name": "app", "digest": map[string]string{"sha256": subject}}}, "predicate": map[string]any{}})
	digest := sha256.Sum256(dssePAE("application/vnd.in-toto+json", statement))
	signature, err := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	material := map[string]any{"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(c.certs[0])}}
	if chain {
		var certificates []map[string]string
		for _, der := range c.certs {
			certificates = append(certificates, map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(der)})
		}
		material = map[string]any{"x509CertificateChain": map[string]any{"certificates": certificates}}
	}
	raw, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": material,
		"dsseEnvelope": map[string]any{"payload": base64.StdEncoding.EncodeToString(statement), "payloadType": "application/vnd.in-toto+json",
			"signatures": []any{map[string]string{"sig": base64.StdEncoding.EncodeToString(signature)}}}})
	return raw
}

func TestBundleCertificateTrust(t *testing.T) {
	subject := subjectDigest("image manifest")
	c := newTestChain(t, x509.ExtKeyUsageCodeSigning, "release@acme.test", "https://ci.acme.test/release")
	now := time.Now()
	statement, identity, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{c.rootPEM}, nil, subject, now)
	if err != nil || identity != "" || statement.PredicateType != "https://sigstore.dev/cosign/sign/v1" {
		t.Fatal("chain bundle", err, identity)
	}
	for _, want := range []string{"release@acme.test", "https://ci.acme.test/release"} {
		if _, identity, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{c.rootPEM}, []string{"other@acme.test", want}, subject, now); err != nil || identity != want {
			t.Fatal("identity", want, err, identity)
		}
	}
	other := newTestChain(t, x509.ExtKeyUsageCodeSigning, "", "")
	server := newTestChain(t, x509.ExtKeyUsageServerAuth, "release@acme.test", "")
	for name, attempt := range map[string]func() error{
		// The v0.3 form carries only the leaf, so its intermediate is unknown.
		"leaf without its intermediate": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, false), []string{c.rootPEM}, nil, subject, now)
			return err
		},
		"another root": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{other.rootPEM}, nil, subject, now)
			return err
		},
		"not for code signing": func() error {
			_, _, err := VerifyBundleCertificate(server.bundle(t, subject, true), []string{server.rootPEM}, nil, subject, now)
			return err
		},
		"another identity": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{c.rootPEM}, []string{"other@acme.test"}, subject, now)
			return err
		},
		"expired": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{c.rootPEM}, nil, subject, now.Add(48*time.Hour))
			return err
		},
		"another subject": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, true), []string{c.rootPEM}, nil, subjectDigest("other manifest"), now)
			return err
		},
		"signed by another key": func() error {
			forged := c
			forged.key = other.key
			_, _, err := VerifyBundleCertificate(forged.bundle(t, subject, true), []string{c.rootPEM}, nil, subject, now)
			return err
		},
		"no roots": func() error {
			_, _, err := VerifyBundleCertificate(c.bundle(t, subject, true), nil, nil, subject, now)
			return err
		},
	} {
		if attempt() == nil {
			t.Fatal("accepted", name)
		}
	}
}

func subjectDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
