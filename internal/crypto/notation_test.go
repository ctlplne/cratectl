// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func notationCert(t testing.TB, usage x509.ExtKeyUsage) (*rsa.PrivateKey, []byte, string) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acme signer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{usage}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func notationEnvelope(t *testing.T, key *rsa.PrivateKey, der []byte, digest, signingTime string) []byte {
	t.Helper()
	enc := base64.RawURLEncoding
	protected := enc.EncodeToString([]byte(`{"alg":"PS256","crit":["io.cncf.notary.signingScheme"],"cty":"application/vnd.cncf.notary.payload.v1+json","io.cncf.notary.signingScheme":"notary.x509","io.cncf.notary.signingTime":"` + signingTime + `"}`))
	payload := enc.EncodeToString([]byte(`{"targetArtifact":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + digest + `","size":100}}`))
	h := sha256.Sum256([]byte(protected + "." + payload))
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"payload": payload, "protected": protected, "header": map[string]any{"x5c": []string{base64.StdEncoding.EncodeToString(der)}}, "signature": enc.EncodeToString(signature)})
	return raw
}

// Notation JWS envelopes verify only under a trusted code-signing root, at
// their signing time, for an unchanged payload.
func TestVerifyNotationJWS(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	now := time.Now().UTC().Format(time.RFC3339)
	key, der, root := notationCert(t, x509.ExtKeyUsageCodeSigning)
	envelope := notationEnvelope(t, key, der, digest, now)
	if got, err := VerifyNotationJWS(envelope, []string{root}, nil, nil); err != nil || got != digest {
		t.Fatal("verify", err, got)
	}
	_, _, other := notationCert(t, x509.ExtKeyUsageCodeSigning)
	if _, err := VerifyNotationJWS(envelope, []string{other}, nil, nil); err == nil {
		t.Fatal("verified under an untrusted root")
	}
	tampered := strings.Replace(string(envelope), `"signature":"`, `"signature":"A`, 1)
	if _, err := VerifyNotationJWS([]byte(tampered), []string{root}, nil, nil); err == nil {
		t.Fatal("verified a changed signature")
	}
	serverKey, serverDER, serverRoot := notationCert(t, x509.ExtKeyUsageServerAuth)
	if _, err := VerifyNotationJWS(notationEnvelope(t, serverKey, serverDER, digest, now), []string{serverRoot}, nil, nil); err == nil {
		t.Fatal("verified without code-signing usage")
	}
	if _, err := VerifyNotationJWS(notationEnvelope(t, key, der, digest, time.Now().Add(-48*time.Hour).UTC().Format(time.RFC3339)), []string{root}, nil, nil); err == nil {
		t.Fatal("verified a signing time outside the certificate's validity")
	}
}
