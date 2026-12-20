// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A minimal CBOR writer for building test envelopes.

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= 0xff:
		return []byte{major<<5 | 24, byte(n)}
	case n <= 0xffff:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	return []byte{major<<5 | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

func cborInt(i int64) []byte {
	if i < 0 {
		return cborHead(1, uint64(-1-i))
	}
	return cborHead(0, uint64(i))
}

func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }

func cborArray(items ...[]byte) []byte {
	return append(cborHead(4, uint64(len(items))), bytes.Join(items, nil)...)
}

// cborMap takes encoded keys and values in turn.
func cborMap(pairs ...[]byte) []byte {
	return append(cborHead(5, uint64(len(pairs)/2)), bytes.Join(pairs, nil)...)
}

func cborTagged(n uint64, v []byte) []byte { return append(cborHead(6, n), v...) }

// coseEnvelope builds a Notary Project COSE_Sign1 envelope signed with
// PS256. headers adds protected header entries, critical labels the crit
// list.
func coseEnvelope(t testing.TB, key *rsa.PrivateKey, der []byte, digest string, signedAt time.Time, critical []string, headers ...[]byte) []byte {
	t.Helper()
	crit := [][]byte{}
	for _, c := range critical {
		crit = append(crit, cborText(c))
	}
	pairs := [][]byte{cborInt(1), cborInt(-37), cborInt(2), cborArray(crit...), cborInt(3), cborText("application/vnd.cncf.notary.payload.v1+json"),
		cborText("io.cncf.notary.signingScheme"), cborText("notary.x509"),
		cborText("io.cncf.notary.signingTime"), cborTagged(1, cborInt(signedAt.Unix()))}
	protected := cborMap(append(pairs, headers...)...)
	payload := []byte(`{"targetArtifact":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + digest + `","size":100}}`)
	h := sha256.Sum256(coseSign1Input(protected, payload))
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	unprotected := cborMap(cborInt(33), cborArray(cborBytes(der)))
	return cborTagged(18, cborArray(cborBytes(protected), unprotected, cborBytes(payload), cborBytes(signature)))
}

// Notary Project COSE envelopes verify only under a trusted code-signing
// root, at their signing time, unexpired, with only the critical headers the
// scheme defines, for an unchanged payload.
func TestVerifyNotationCOSE(t *testing.T) {
	digest := "sha256:" + strings.Repeat("cd", 32)
	now := time.Now()
	key, der, root := notationCert(t, x509.ExtKeyUsageCodeSigning)
	scheme := []string{"io.cncf.notary.signingScheme"}
	envelope := coseEnvelope(t, key, der, digest, now, scheme)
	if got, err := VerifyNotationCOSE(envelope, []string{root}, nil, nil); err != nil || got != digest {
		t.Fatal("verify", err, got)
	}
	// The untagged message verifies too.
	untagged := envelope[len(cborHead(6, 18)):]
	if got, err := VerifyNotationCOSE(untagged, []string{root}, nil, nil); err != nil || got != digest {
		t.Fatal("verify untagged", err, got)
	}
	_, _, other := notationCert(t, x509.ExtKeyUsageCodeSigning)
	serverKey, serverDER, serverRoot := notationCert(t, x509.ExtKeyUsageServerAuth)
	tampered := bytes.Replace(envelope, []byte(digest), []byte("sha256:"+strings.Repeat("ef", 32)), 1)
	hour := now.Add(time.Hour)
	for name, c := range map[string]struct {
		envelope []byte
		root     string
	}{
		"untrusted root":   {envelope, other},
		"changed payload":  {tampered, root},
		"no code signing":  {coseEnvelope(t, serverKey, serverDER, digest, now, scheme), serverRoot},
		"outside validity": {coseEnvelope(t, key, der, digest, now.Add(-48*time.Hour), scheme), root},
		"unknown critical": {coseEnvelope(t, key, der, digest, now, append(scheme, "io.cncf.notary.verificationPlugin"), cborText("io.cncf.notary.verificationPlugin"), cborText("acme")), root},
		"scheme not critical": {coseEnvelope(t, key, der, digest, now, []string{"io.cncf.notary.expiry"},
			cborText("io.cncf.notary.expiry"), cborTagged(1, cborInt(hour.Unix()))), root},
		"expired": {coseEnvelope(t, key, der, digest, now, append(scheme, "io.cncf.notary.expiry"),
			cborText("io.cncf.notary.expiry"), cborTagged(1, cborInt(now.Add(-time.Minute).Unix()))), root},
		"expiry not critical": {coseEnvelope(t, key, der, digest, now, scheme,
			cborText("io.cncf.notary.expiry"), cborTagged(1, cborInt(hour.Unix()))), root},
	} {
		if _, err := VerifyNotationCOSE(c.envelope, []string{c.root}, nil, nil); !errors.Is(err, ErrNotation) {
			t.Fatal(name, "verified:", err)
		}
	}
	// An unexpired envelope whose expiry is critical verifies.
	if _, err := VerifyNotationCOSE(coseEnvelope(t, key, der, digest, now, append(scheme, "io.cncf.notary.expiry"),
		cborText("io.cncf.notary.expiry"), cborTagged(1, cborInt(hour.Unix()))), []string{root}, nil, nil); err != nil {
		t.Fatal("an unexpired envelope", err)
	}
}

// The CBOR reader accepts definite, bounded data items and refuses
// indefinite lengths, floats, duplicate or non-scalar map keys, truncation,
// trailing bytes and deep nesting.
func TestDecodeCBORBounds(t *testing.T) {
	v, err := decodeCBOR(cborMap(cborInt(1), cborArray(cborInt(-7), cborText("a"), cborBytes([]byte{1, 2})), cborText("k"), cborTagged(1, cborInt(5))))
	m, ok := v.(map[any]any)
	if err != nil || !ok || m[int64(1)].([]any)[0] != int64(-7) || m["k"].(cborTag).Value != int64(5) {
		t.Fatal("decode", v, err)
	}
	deep := cborInt(0)
	for range maxCBORDepth + 2 {
		deep = cborArray(deep)
	}
	for name, raw := range map[string][]byte{
		"indefinite array": {0x9f, 0x01, 0xff},
		"float":            {0xfb, 0, 0, 0, 0, 0, 0, 0, 0},
		"duplicate key":    cborMap(cborInt(1), cborInt(2), cborInt(1), cborInt(3)),
		"array key":        cborMap(cborArray(), cborInt(1)),
		"truncated":        cborBytes([]byte("abc"))[:3],
		"trailing":         append(cborInt(1), 0x01),
		"invalid text":     {0x62, 0xff, 0xfe},
		"deep":             deep,
		"huge length":      {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := decodeCBOR(raw); err == nil {
			t.Fatal(name, "decoded")
		}
	}
}

// Arbitrary bytes never panic the COSE verifier or its CBOR reader.
func FuzzVerifyNotationCOSE(f *testing.F) {
	key, der, root := notationCert(f, x509.ExtKeyUsageCodeSigning)
	f.Add(coseEnvelope(f, key, der, "sha256:"+strings.Repeat("cd", 32), time.Now(), []string{"io.cncf.notary.signingScheme"}))
	f.Add([]byte{0x9f, 0x01, 0xff})
	f.Add(cborTagged(18, cborArray(cborBytes(nil), cborMap(), cborBytes(nil), cborBytes(nil))))
	roots := []string{root}
	f.Fuzz(func(t *testing.T, envelope []byte) {
		_, _ = VerifyNotationCOSE(envelope, roots, nil, nil)
	})
}

// Revocation lists apply to a certificate when its issuer signed them: a
// current list naming the signing certificate refuses its JWS and COSE
// signatures, a stale list refuses them because it cannot vouch, and lists
// from another issuer or forged under the issuer's name are ignored.
func TestNotationRevocationLists(t *testing.T) {
	now := time.Now()
	authority := func(name string) (*rsa.PrivateKey, *x509.Certificate) {
		t.Helper()
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		return key, cert
	}
	caKey, ca := authority("acme root")
	otherKey, other := authority("other root")
	forgerKey, forger := authority("acme root")
	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "acme signer"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	list := func(key *rsa.PrivateKey, issuer *x509.Certificate, next time.Time, revoked ...int64) string {
		t.Helper()
		entries := []x509.RevocationListEntry{}
		for _, serial := range revoked {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: now.Add(-time.Minute)})
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: next, RevokedCertificateEntries: entries}, issuer, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	day := now.Add(24 * time.Hour)
	envelopes := map[string]func([]string) (string, error){
		"cose": func(lists []string) (string, error) {
			return VerifyNotationCOSE(coseEnvelope(t, leafKey, leafDER, digest, now, []string{"io.cncf.notary.signingScheme"}), []string{root}, lists, nil)
		},
		"jws": func(lists []string) (string, error) {
			return VerifyNotationJWS(notationEnvelope(t, leafKey, leafDER, digest, now.UTC().Format(time.RFC3339)), []string{root}, lists, nil)
		},
	}
	for format, verify := range envelopes {
		for name, c := range map[string]struct {
			lists []string
			ok    bool
		}{
			"no lists":         {nil, true},
			"current list":     {[]string{list(caKey, ca, day)}, true},
			"revoked":          {[]string{list(caKey, ca, day, 77)}, false},
			"revoked and kept": {[]string{list(caKey, ca, day), list(caKey, ca, day, 77)}, false},
			"stale list":       {[]string{list(caKey, ca, now.Add(-time.Minute))}, false},
			"stale and fresh":  {[]string{list(caKey, ca, now.Add(-time.Minute)), list(caKey, ca, day)}, true},
			"another issuer":   {[]string{list(otherKey, other, day, 77)}, true},
			"forged":           {[]string{list(forgerKey, forger, day, 77)}, true},
		} {
			got, err := verify(c.lists)
			if c.ok != (err == nil) || c.ok && got != digest {
				t.Fatal(format, name, got, err)
			}
		}
	}
	if _, err := ParseRevocationLists([]string{root}); err == nil {
		t.Fatal("a certificate was accepted as a revocation list")
	}
}
