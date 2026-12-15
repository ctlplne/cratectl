// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func signedBundle(t *testing.T, statement string, sign func([]byte) []byte) []byte {
	t.Helper()
	payloadType := "application/vnd.in-toto+json"
	envelope := map[string]any{"payload": base64.StdEncoding.EncodeToString([]byte(statement)), "payloadType": payloadType,
		"signatures": []map[string]string{{"keyid": "", "sig": base64.StdEncoding.EncodeToString(sign(dssePAE(payloadType, []byte(statement))))}}}
	raw, err := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "dsseEnvelope": envelope})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Bundles verify offline only under trusted keys, for the named subject and
// unchanged statements.
func TestVerifyBundleStatement(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPublic, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	subject := strings.Repeat("ab", 32)
	statement := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"app","digest":{"sha256":"` + subject + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`
	ecBundle := signedBundle(t, statement, func(m []byte) []byte {
		d := sha256.Sum256(m)
		s, _ := ecdsa.SignASN1(rand.Reader, ec, d[:])
		return s
	})
	edBundle := signedBundle(t, statement, func(m []byte) []byte { return ed25519.Sign(edPrivate, m) })
	ecPEM, edPEM := publicPEM(t, &ec.PublicKey), publicPEM(t, edPublic)
	got, key, err := VerifyBundleStatement(ecBundle, []string{edPEM, ecPEM}, subject)
	if err != nil || key != 1 || got.PredicateType != "https://slsa.dev/provenance/v1" {
		t.Fatal("ECDSA bundle", err, key, got)
	}
	if _, key, err := VerifyBundleStatement(edBundle, []string{ecPEM, edPEM}, subject); err != nil || key != 1 {
		t.Fatal("Ed25519 bundle", err, key)
	}
	if _, _, err := VerifyBundleStatement(ecBundle, []string{edPEM}, subject); err == nil {
		t.Fatal("verified under an untrusted key")
	}
	if _, _, err := VerifyBundleStatement(ecBundle, []string{ecPEM}, strings.Repeat("cd", 32)); err == nil {
		t.Fatal("verified for another subject")
	}
	var b map[string]map[string]any
	json.Unmarshal(ecBundle, &b)
	b["dsseEnvelope"]["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(statement, "provenance", "other", 1)))
	tampered, _ := json.Marshal(b)
	if _, _, err := VerifyBundleStatement(tampered, []string{ecPEM}, subject); err == nil {
		t.Fatal("verified a changed statement")
	}
}
