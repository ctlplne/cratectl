// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// conformanceDir holds cases from sigstore-conformance (Apache-2.0; see its
// README): Rekor v2 entries dated by RFC 3161 timestamps, and Rekor v1
// checkpoint, inclusion proof and timestamp cases.
const conformanceDir = "testdata/sigstore/conformance"

// The conformance suite's defaults for a case that names no identity.
const (
	conformanceIdentity = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main"
	conformanceIssuer   = "https://token.actions.githubusercontent.com"
)

// TestSigstoreConformanceCases verifies each case's bundle against its
// trusted root, or Sigstore's production root, for its identity. A case
// whose name ends in _fail must not verify; every other case must, and
// must sign the conformance artifact: its digest for a message signature,
// or an in-toto statement naming its SHA-256 as a subject.
func TestSigstoreConformanceCases(t *testing.T) {
	cases, err := os.ReadDir(conformanceDir)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := os.ReadFile(filepath.Join(conformanceDir, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	production := sigstoreFixture(t, "trusted_root.json")
	ran := 0
	for _, c := range cases {
		if !c.IsDir() {
			continue
		}
		ran++
		name := c.Name()
		t.Run(name, func(t *testing.T) {
			read := func(file string, fallback []byte) []byte {
				t.Helper()
				raw, err := os.ReadFile(filepath.Join(conformanceDir, name, file))
				if errors.Is(err, fs.ErrNotExist) && fallback != nil {
					return fallback
				}
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			root, err := ParseSigstoreTrustedRoot(read("trusted_root.json", production))
			if err != nil {
				t.Fatalf("trusted root: %v", err)
			}
			identity := SigstoreIdentity{
				Issuer:        strings.TrimSpace(string(read("issuer", []byte(conformanceIssuer)))),
				SubjectPrefix: strings.TrimSpace(string(read("identity", []byte(conformanceIdentity)))),
			}
			signature, err := VerifySigstoreBundle(root, read("bundle.sigstore.json", nil), []SigstoreIdentity{identity})
			if strings.HasSuffix(name, "_fail") {
				if !errors.Is(err, ErrSigstoreBundle) {
					t.Fatalf("verified a failing case: %+v, %v", signature, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if signature.Subject != identity.SubjectPrefix || signature.Issuer != identity.Issuer || signature.Integrated.IsZero() {
				t.Fatalf("signature = %+v", signature)
			}
			subject := read("artifact", artifact)
			if signature.MessageDigest != "" {
				for _, h := range sigstoreHashes {
					if h.name == signature.MessageAlgorithm && signature.MessageDigest == hex.EncodeToString(digestWith(h.hash, subject)) {
						return
					}
				}
				t.Fatalf("message digest %s %s is not the artifact's", signature.MessageAlgorithm, signature.MessageDigest)
			}
			var statement InTotoStatement
			if err := json.Unmarshal(signature.Payload, &statement); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(subject)
			for _, s := range statement.Subject {
				if s.Digest["sha256"] == hex.EncodeToString(sum[:]) {
					return
				}
			}
			t.Fatalf("statement %s names no subject with the artifact's digest", signature.Payload)
		})
	}
	if ran < 40 {
		t.Fatalf("ran %d conformance cases", ran)
	}
}

// A Rekor v2 checkpoint is verified only for a log whose URL in the trusted
// root names it; a bundle may not repeat an entry or carry more than eight
// timestamps; and a message signature's SHA-384 digest is reported as such,
// never as a SHA-256 one that callers compare with artifacts' digests.
func TestSigstoreRekorV2Boundaries(t *testing.T) {
	read := func(c, file string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(conformanceDir, c, file))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	beacon := []SigstoreIdentity{{Issuer: conformanceIssuer, SubjectPrefix: conformanceIdentity}}
	rootJSON, bundle := read("rekor2-happy-path", "trusted_root.json"), read("rekor2-happy-path", "bundle.sigstore.json")
	root, err := ParseSigstoreTrustedRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySigstoreBundle(root, bundle, beacon); err != nil {
		t.Fatal(err)
	}
	unnamed, err := ParseSigstoreTrustedRoot(mutate(t, rootJSON, func(r map[string]any) {
		for _, log := range r["tlogs"].([]any) {
			delete(log.(map[string]any), "baseUrl")
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	repeated := mutate(t, bundle, func(b map[string]any) {
		material := b["verificationMaterial"].(map[string]any)
		material["tlogEntries"] = append(material["tlogEntries"].([]any), entry(b))
	})
	crowded := mutate(t, bundle, func(b map[string]any) {
		data := b["verificationMaterial"].(map[string]any)["timestampVerificationData"].(map[string]any)
		stamps := data["rfc3161Timestamps"].([]any)
		for len(stamps) < 9 {
			stamps = append(stamps, stamps[0])
		}
		data["rfc3161Timestamps"] = stamps
	})
	for name, c := range map[string]struct {
		root   *SigstoreTrustedRoot
		bundle []byte
	}{"log without a URL": {unnamed, bundle}, "repeated entry": {root, repeated}, "nine timestamps": {root, crowded}} {
		if _, err := VerifySigstoreBundle(c.root, c.bundle, beacon); !errors.Is(err, ErrSigstoreBundle) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	p384, err := ParseSigstoreTrustedRoot(read("rekor2-ephemeral-ecdsa-p384", "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	account := []SigstoreIdentity{{Issuer: "https://accounts.google.com", SubjectPrefix: "untrusted-sa@sigstore-conformance.iam.gserviceaccount.com"}}
	signature, err := VerifySigstoreBundle(p384, read("rekor2-ephemeral-ecdsa-p384", "bundle.sigstore.json"), account)
	if err != nil || signature.MessageAlgorithm != "SHA2_384" || len(signature.MessageDigest) != 96 || signature.MessageSHA256 != "" {
		t.Fatalf("signature = %+v, %v", signature, err)
	}
}

// Arbitrary bytes never panic the RFC 3161 token verifier. The seed is a
// real time-stamp response from a conformance case.
func FuzzVerifyTimestamp(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join(conformanceDir, "rekor2-happy-path", "trusted_root.json"))
	if err != nil {
		f.Fatal(err)
	}
	root, err := ParseSigstoreTrustedRoot(raw)
	if err != nil {
		f.Fatal(err)
	}
	bundle, err := os.ReadFile(filepath.Join(conformanceDir, "rekor2-happy-path", "bundle.sigstore.json"))
	if err != nil {
		f.Fatal(err)
	}
	var b struct {
		VerificationMaterial struct {
			Timestamps struct {
				RFC3161 []struct {
					SignedTimestamp []byte `json:"signedTimestamp"`
				} `json:"rfc3161Timestamps"`
			} `json:"timestampVerificationData"`
		} `json:"verificationMaterial"`
		MessageSignature struct {
			Signature []byte `json:"signature"`
		} `json:"messageSignature"`
	}
	if err := json.Unmarshal(bundle, &b); err != nil || len(b.VerificationMaterial.Timestamps.RFC3161) == 0 {
		f.Fatal("seed timestamp", err)
	}
	message := b.MessageSignature.Signature
	f.Add(b.VerificationMaterial.Timestamps.RFC3161[0].SignedTimestamp)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		_, _ = root.verifyTimestamp(der, message)
	})
}
