// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
)

// MaxDSSEBytes bounds one DSSE envelope or Sigstore bundle.
const MaxDSSEBytes = 1 << 20

// ErrDSSE reports an envelope that is malformed or carries no signature that
// verifies under a trusted key.
var ErrDSSE = errors.New("envelope has no signature from a trusted key")

// DSSEEnvelope is a Dead Simple Signing Envelope.
type DSSEEnvelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// dssePAE is the DSSE v1 pre-authentication encoding.
func dssePAE(payloadType string, payload []byte) []byte {
	out := []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " ")
	return append(out, payload...)
}

func verifyWithKey(key any, message, signature []byte) bool {
	digest := sha256.Sum256(message)
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest[:], signature) {
			return true
		}
		return len(signature) == 64 && ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, signature)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil || rsa.VerifyPSS(k, crypto.SHA256, digest[:], signature, nil) == nil
	}
	return false
}

// VerifyDSSE verifies a DSSE envelope under the trusted PEM public keys and
// returns its payload type, payload and the index of the key that verified.
func VerifyDSSE(envelope DSSEEnvelope, trusted []string) (string, []byte, int, error) {
	payload, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil || envelope.PayloadType == "" || len(envelope.Signatures) == 0 || len(envelope.Signatures) > 16 {
		return "", nil, -1, ErrDSSE
	}
	pae := dssePAE(envelope.PayloadType, payload)
	keys := make([]any, len(trusted))
	for n, raw := range trusted {
		keys[n], _ = ParseTrustedKey(raw)
	}
	for _, s := range envelope.Signatures {
		signature, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for n, key := range keys {
			if key != nil && verifyWithKey(key, pae, signature) {
				return envelope.PayloadType, payload, n, nil
			}
		}
	}
	return "", nil, -1, ErrDSSE
}

// InTotoStatement is the part of an in-toto statement verification needs.
type InTotoStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate json.RawMessage `json:"predicate"`
}

// VerifyBundleStatement verifies a Sigstore bundle's DSSE envelope carrying
// an in-toto statement under trusted keys, offline, and requires the
// statement to name the subject SHA-256. It returns the predicate type and
// the verifying key's index.
func VerifyBundleStatement(bundle []byte, trusted []string, subjectSHA256 string) (InTotoStatement, int, error) {
	var statement InTotoStatement
	if len(bundle) > MaxDSSEBytes {
		return statement, -1, ErrDSSE
	}
	var b struct {
		MediaType    string        `json:"mediaType"`
		DSSEEnvelope *DSSEEnvelope `json:"dsseEnvelope"`
	}
	if json.Unmarshal(bundle, &b) != nil || b.DSSEEnvelope == nil {
		return statement, -1, ErrDSSE
	}
	payloadType, payload, key, err := VerifyDSSE(*b.DSSEEnvelope, trusted)
	if err != nil || payloadType != "application/vnd.in-toto+json" {
		return statement, -1, ErrDSSE
	}
	if json.Unmarshal(payload, &statement) != nil || statement.PredicateType == "" {
		return statement, -1, ErrDSSE
	}
	for _, s := range statement.Subject {
		if s.Digest["sha256"] == subjectSHA256 {
			return statement, key, nil
		}
	}
	return statement, -1, ErrDSSE
}
