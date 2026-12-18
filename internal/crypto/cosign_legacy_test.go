// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"
)

func signLegacy(t *testing.T, key *ecdsa.PrivateKey, message []byte) string {
	t.Helper()
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(signature)
}

func ecdsaPublicPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// Legacy cosign signatures verify under a trusted key or a certificate from
// a trusted root, and only for the manifest digest or subject they name.
func TestLegacyCosignSignatures(t *testing.T) {
	manifest := "sha256:" + subjectDigest("image manifest")
	payload, _ := json.Marshal(map[string]any{"critical": map[string]any{"identity": map[string]string{"docker-reference": "registry.test/app"},
		"image": map[string]string{"docker-manifest-digest": manifest}, "type": "cosign container image signature"}, "optional": nil})
	c := newTestChain(t, x509.ExtKeyUsageCodeSigning, "release@acme.test", "")
	other := newTestChain(t, x509.ExtKeyUsageCodeSigning, "release@acme.test", "")
	now := time.Now()
	keys := LegacySigner{Keys: []string{ecdsaPublicPEM(t, other.key), ecdsaPublicPEM(t, c.key)}, At: now}
	signature := signLegacy(t, c.key, payload)
	if key, identity, err := VerifySimpleSigning(payload, signature, "", "", keys, manifest); err != nil || key != 1 || identity != "" {
		t.Fatal("key signature", key, identity, err)
	}
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.certs[0]}))
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.certs[1]}))
	roots := LegacySigner{Roots: []string{c.rootPEM}, Identities: []string{"release@acme.test"}, At: now}
	if key, identity, err := VerifySimpleSigning(payload, signature, leaf, chain, roots, manifest); err != nil || key != -1 || identity != "release@acme.test" {
		t.Fatal("certificate signature", key, identity, err)
	}
	statement, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
		"subject": []any{map[string]any{"name": "app", "digest": map[string]string{"sha256": manifest[7:]}}}, "predicate": map[string]any{}})
	envelope, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString(statement),
		"signatures": []any{map[string]string{"sig": signLegacy(t, c.key, dssePAE("application/vnd.in-toto+json", statement))}}})
	if st, key, _, err := VerifyEnvelopeStatement(envelope, "", "", keys, manifest[7:]); err != nil || key != 1 || st.PredicateType != "https://slsa.dev/provenance/v1" {
		t.Fatal("key attestation", key, err)
	}
	if _, _, identity, err := VerifyEnvelopeStatement(envelope, leaf, chain, roots, manifest[7:]); err != nil || identity != "release@acme.test" {
		t.Fatal("certificate attestation", identity, err)
	}
	forgedPayload, _ := json.Marshal(map[string]any{"critical": map[string]any{"image": map[string]string{"docker-manifest-digest": manifest}, "type": "something else"}})
	for name, attempt := range map[string]func() error{
		"another manifest": func() error {
			_, _, err := VerifySimpleSigning(payload, signature, "", "", keys, "sha256:"+subjectDigest("other"))
			return err
		},
		"an untrusted key": func() error {
			_, _, err := VerifySimpleSigning(payload, signature, "", "", LegacySigner{Keys: []string{ecdsaPublicPEM(t, other.key)}, At: now}, manifest)
			return err
		},
		"a payload of another type": func() error {
			_, _, err := VerifySimpleSigning(forgedPayload, signLegacy(t, c.key, forgedPayload), "", "", keys, manifest)
			return err
		},
		"a certificate from another root": func() error {
			_, _, err := VerifySimpleSigning(payload, signature, leaf, chain, LegacySigner{Roots: []string{other.rootPEM}, At: now}, manifest)
			return err
		},
		"another identity": func() error {
			_, _, err := VerifySimpleSigning(payload, signature, leaf, chain, LegacySigner{Roots: []string{c.rootPEM}, Identities: []string{"deploy@acme.test"}, At: now}, manifest)
			return err
		},
		"a certificate without roots": func() error {
			_, _, err := VerifySimpleSigning(payload, signature, leaf, chain, LegacySigner{At: now}, manifest)
			return err
		},
		"an attestation about another subject": func() error {
			_, _, _, err := VerifyEnvelopeStatement(envelope, "", "", keys, subjectDigest("other"))
			return err
		},
	} {
		if attempt() == nil {
			t.Fatal("accepted", name)
		}
	}
}
