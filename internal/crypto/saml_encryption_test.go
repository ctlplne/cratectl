// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func samlCertificate(t *testing.T, key any, public any, notAfter time.Time) []byte {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "sp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLoadSAMLEncryptionKeyBindsCertificateToKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate := samlCertificate(t, key, &key.PublicKey, time.Now().Add(time.Hour))
	for name, k := range map[string][]byte{"pkcs8": keyPEM, "pkcs1": pkcs1PEM} {
		loaded, err := LoadSAMLEncryptionKey(k, certificate, time.Now())
		if err != nil {
			t.Fatal(name, err)
		}
		private, der, err := loaded.GetKeyPair()
		if err != nil || !private.Equal(key) || len(der) == 0 || loaded.Certificate() == "" {
			t.Fatal(name, "key pair", err)
		}
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallPKCS8, _ := x509.MarshalPKCS8PrivateKey(small)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ellipticPKCS8, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, c := range map[string][2][]byte{
		"other key's certificate": {keyPEM, samlCertificate(t, other, &other.PublicKey, time.Now().Add(time.Hour))},
		"expired certificate":     {keyPEM, samlCertificate(t, key, &key.PublicKey, time.Now().Add(-time.Minute))},
		"1024-bit key":            {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: smallPKCS8}), samlCertificate(t, small, &small.PublicKey, time.Now().Add(time.Hour))},
		"ECDSA key":               {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ellipticPKCS8}), certificate},
		"two certificates":        {keyPEM, append(append([]byte{}, certificate...), certificate...)},
		"not PEM":                 {[]byte("key"), certificate},
	} {
		if _, err := LoadSAMLEncryptionKey(c[0], c[1], time.Now()); err == nil {
			t.Error("accepted", name)
		}
	}
}
