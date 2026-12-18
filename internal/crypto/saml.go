// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// SAMLSigningCertificates parses the base64 DER signing certificates an
// identity provider publishes in its metadata (ADR 0144). Expired
// certificates are skipped; at least one must remain.
func SAMLSigningCertificates(encoded []string, now time.Time) ([]*x509.Certificate, error) {
	out := []*x509.Certificate{}
	for _, e := range encoded {
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(e), ""))
		if err != nil || len(raw) > 16<<10 {
			continue
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || now.After(cert.NotAfter) {
			continue
		}
		out = append(out, cert)
		if len(out) == 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the identity provider publishes no current signing certificate")
	}
	return out, nil
}

// VerifyHexSignature verifies a Hex registry resource's RSA PKCS#1 v1.5
// SHA-512 signature with the repository's PEM public key (ADR 0145).
func VerifyHexSignature(publicKeyPEM, payload, signature []byte) error {
	key, err := HexPublicKey(publicKeyPEM)
	if err != nil {
		return err
	}
	digest := sha512.Sum512(payload)
	if rsa.VerifyPKCS1v15(key, crypto.SHA512, digest[:], signature) != nil {
		return errors.New("the registry signature does not verify with the repository's public key")
	}
	return nil
}

// HexPublicKey parses a Hex repository's PEM RSA public key.
func HexPublicKey(publicKeyPEM []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil || (block.Type != "PUBLIC KEY" && block.Type != "RSA PUBLIC KEY") {
		return nil, errors.New("the public key is not PEM")
	}
	var parsed any
	var err error
	if block.Type == "RSA PUBLIC KEY" {
		parsed, err = x509.ParsePKCS1PublicKey(block.Bytes)
	} else {
		parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("the public key is not an RSA key of at least 2048 bits")
	}
	return key, nil
}

// SAMLEncryptionKey is cratectl's own service-provider key for encrypted SAML
// assertions (ADR 0144). Identity providers encrypt assertions to the
// certificate the SP metadata publishes, and cratectl decrypts them with the
// key. The operator supplies both; cratectl never issues certificates. It
// satisfies goxmldsig's X509KeyStore, through which gosaml2 decrypts.
type SAMLEncryptionKey struct {
	key         *rsa.PrivateKey
	certificate []byte
}

func (k *SAMLEncryptionKey) GetKeyPair() (*rsa.PrivateKey, []byte, error) {
	return k.key, k.certificate, nil
}

// Certificate is the certificate's base64 DER, as SP metadata carries it.
func (k *SAMLEncryptionKey) Certificate() string {
	return base64.StdEncoding.EncodeToString(k.certificate)
}

// LoadSAMLEncryptionKey reads a PEM RSA private key (PKCS#1 or PKCS#8) of
// 2048–8192 bits and one PEM certificate for its public key, current at now.
func LoadSAMLEncryptionKey(keyPEM, certificatePEM []byte, now time.Time) (*SAMLEncryptionKey, error) {
	keyBlock, _ := pem.Decode(keyPEM)
	certificateBlock, rest := pem.Decode(certificatePEM)
	if keyBlock == nil || certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" ||
		len(certificateBlock.Bytes) > 16<<10 {
		return nil, errors.New("supply one PEM private key and one PEM certificate")
	}
	var parsed any
	var err error
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		err = errors.New("unsupported key block")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 {
		return nil, errors.New("the SAML encryption key must be an unencrypted RSA key of 2048–8192 bits")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return nil, errors.New("the SAML encryption certificate is not a valid X.509 certificate")
	}
	if public, ok := certificate.PublicKey.(*rsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		return nil, errors.New("the SAML encryption certificate does not name the key")
	}
	if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return nil, errors.New("the SAML encryption certificate is not current")
	}
	return &SAMLEncryptionKey{key: key, certificate: certificateBlock.Bytes}, nil
}
