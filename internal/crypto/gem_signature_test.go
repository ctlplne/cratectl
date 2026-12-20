// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// gemCert issues a certificate the way gem cert does: CA:FALSE, signed by
// parent (or itself when parent is nil).
func gemCert(t *testing.T, subject string, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer, notBefore, notAfter time.Time) (*x509.Certificate, string) {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: subject},
		NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: false,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// gemSign signs each member's digest as gem build does.
func gemSign(t *testing.T, key crypto.Signer, digests map[string][]byte) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for member, digest := range digests {
		var signature []byte
		var err error
		if _, ok := key.(ed25519.PrivateKey); ok {
			signature, err = key.Sign(rand.Reader, digest, crypto.Hash(0))
		} else {
			hashed := sha256.Sum256(digest)
			signature, err = key.Sign(rand.Reader, hashed[:], crypto.SHA256)
		}
		if err != nil {
			t.Fatal(err)
		}
		out[member] = signature
	}
	return out
}

func TestVerifyGemSignaturesAppliesHighSecurityRules(t *testing.T) {
	now := time.Now().UTC()
	valid := [2]time.Time{now.Add(-time.Hour), now.Add(365 * 24 * time.Hour)}
	rootKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	root, rootPEM := gemCert(t, "root", rootKey, nil, nil, valid[0], valid[1])
	digests := map[string][]byte{}
	for _, member := range []string{"metadata.gz", "data.tar.gz", "checksums.yaml.gz"} {
		sum := sha256.Sum256([]byte(member))
		digests[member] = sum[:]
	}
	// A self-signed RSA certificate signing the gem itself.
	signer, err := VerifyGemSignatures([]string{rootPEM}, digests, gemSign(t, rootKey, digests), []string{rootPEM}, now)
	if err != nil || signer.Subject != "CN=root" || len(signer.Fingerprint) != 64 {
		t.Fatal("self-signed RSA", signer, err)
	}
	// A root re-signed with the same key and subject stays trusted.
	_, renewedPEM := gemCert(t, "root", rootKey, nil, nil, valid[0], valid[1].Add(time.Hour))
	if _, err := VerifyGemSignatures([]string{rootPEM}, digests, gemSign(t, rootKey, digests), []string{renewedPEM}, now); err != nil {
		t.Fatal("a re-signed root", err)
	}
	// ECDSA and Ed25519 signers issued by the root.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ecPEM := gemCert(t, "ec signer", ecKey, root, rootKey, valid[0], valid[1])
	if signer, err := VerifyGemSignatures([]string{rootPEM, ecPEM}, digests, gemSign(t, ecKey, digests), []string{rootPEM}, now); err != nil || signer.Subject != "CN=ec signer" {
		t.Fatal("ECDSA signer", signer, err)
	}
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	_, edPEM := gemCert(t, "ed signer", edKey, root, rootKey, valid[0], valid[1])
	if _, err := VerifyGemSignatures([]string{rootPEM, edPEM}, digests, gemSign(t, edKey, digests), []string{rootPEM}, now); err != nil {
		t.Fatal("Ed25519 signer", err)
	}

	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, otherPEM := gemCert(t, "root", otherKey, nil, nil, valid[0], valid[1])
	_, strayPEM := gemCert(t, "stray", ecKey, nil, nil, valid[0], valid[1])
	_, expiredPEM := gemCert(t, "root", rootKey, nil, nil, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	_, laterPEM := gemCert(t, "root", rootKey, nil, nil, now.Add(time.Hour), valid[1])
	other, _ := gemCert(t, "other root", otherKey, nil, nil, valid[0], valid[1])
	_, unlinkedPEM := gemCert(t, "ec signer", ecKey, other, otherKey, valid[0], valid[1])
	tampered := map[string][]byte{}
	for member, digest := range digests {
		tampered[member] = digest
	}
	sum := sha256.Sum256([]byte("changed"))
	tampered["data.tar.gz"] = sum[:]
	signatures := gemSign(t, rootKey, digests)
	missing := map[string][]byte{"metadata.gz": signatures["metadata.gz"], "data.tar.gz": signatures["data.tar.gz"]}
	for name, c := range map[string]struct {
		chain           []string
		digests, signed map[string][]byte
		roots           []string
	}{
		"untrusted root":            {[]string{rootPEM}, digests, signatures, []string{otherPEM}},
		"no roots":                  {[]string{rootPEM}, digests, signatures, nil},
		"tampered member":           {[]string{rootPEM}, tampered, signatures, []string{rootPEM}},
		"missing signature":         {[]string{rootPEM}, digests, missing, []string{rootPEM}},
		"expired certificate":       {[]string{expiredPEM}, digests, signatures, []string{rootPEM}},
		"certificate not yet valid": {[]string{laterPEM}, digests, signatures, []string{rootPEM}},
		"root not self-signed":      {[]string{unlinkedPEM}, digests, gemSign(t, ecKey, digests), []string{rootPEM}},
		"signer not issued by root": {[]string{rootPEM, unlinkedPEM}, digests, gemSign(t, ecKey, digests), []string{rootPEM}},
		"signer is not the last":    {[]string{rootPEM, ecPEM}, digests, signatures, []string{rootPEM}},
		"unsigned":                  {[]string{rootPEM}, digests, map[string][]byte{}, []string{rootPEM}},
		"no chain":                  {nil, digests, signatures, []string{rootPEM}},
		"self-signed stray signer":  {[]string{strayPEM}, digests, gemSign(t, ecKey, digests), []string{rootPEM}},
	} {
		if _, err := VerifyGemSignatures(c.chain, c.digests, c.signed, c.roots, now); !errors.Is(err, ErrGemSignature) {
			t.Fatal(name, "was accepted", err)
		}
	}
}
