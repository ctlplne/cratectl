// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// The fixtures are public: Sigstore's trusted root from sigstore/root-signing
// and the npm registry's attestations of semver 7.8.6, whose SLSA provenance
// GitHub Actions signed keylessly and Rekor recorded.
const (
	semverWorkflow = "https://github.com/npm/node-semver/.github/workflows/release-integration.yml@refs/heads/main"
	githubIssuer   = "https://token.actions.githubusercontent.com"
)

func sigstoreFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/sigstore/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// mutate decodes a bundle, changes it and encodes it again.
func mutate(t *testing.T, raw []byte, change func(map[string]any)) []byte {
	t.Helper()
	var bundle map[string]any
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	change(bundle)
	out, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func entry(bundle map[string]any) map[string]any {
	return bundle["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
}

func TestSigstoreBundleVerifiesPublishedProvenance(t *testing.T) {
	root, err := ParseSigstoreTrustedRoot(sigstoreFixture(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := sigstoreFixture(t, "semver-7.8.6-provenance.sigstore.json")
	repository := []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/npm/node-semver/"}}
	signature, err := VerifySigstoreBundle(root, bundle, repository)
	if err != nil {
		t.Fatal(err)
	}
	var statement InTotoStatement
	if json.Unmarshal(signature.Payload, &statement) != nil || len(statement.Subject) != 1 || statement.Subject[0].Name != "pkg:npm/semver@7.8.6" ||
		signature.Subject != semverWorkflow || signature.Issuer != githubIssuer || signature.PayloadType != "application/vnd.in-toto+json" ||
		signature.Integrated.Year() != 2026 || signature.LogIndex <= 0 {
		t.Fatal("verified signature", signature.Subject, signature.Issuer, signature.Integrated, statement)
	}

	refused := map[string]struct {
		root       []byte
		bundle     []byte
		identities []SigstoreIdentity
	}{
		"another repository": {nil, bundle, []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/npm/cli/"}}},
		"another issuer":     {nil, bundle, []SigstoreIdentity{{Issuer: "https://accounts.google.com", SubjectPrefix: "https://github.com/npm/node-semver/"}}},
		"no identity":        {nil, bundle, nil},
		"changed payload": {nil, mutate(t, bundle, func(b map[string]any) {
			envelope := b["dsseEnvelope"].(map[string]any)
			payload, _ := base64.StdEncoding.DecodeString(envelope["payload"].(string))
			envelope["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), "semver@7.8.6", "semver@7.8.7", 1)))
		}), repository},
		"changed integration time": {nil, mutate(t, bundle, func(b map[string]any) {
			entry(b)["integratedTime"] = "1793639999"
		}), repository},
		"changed entry timestamp signature": {nil, mutate(t, bundle, func(b map[string]any) {
			promise := entry(b)["inclusionPromise"].(map[string]any)
			set, _ := base64.StdEncoding.DecodeString(promise["signedEntryTimestamp"].(string))
			set[len(set)-1] ^= 1
			promise["signedEntryTimestamp"] = base64.StdEncoding.EncodeToString(set)
		}), repository},
		"no entry timestamp": {nil, mutate(t, bundle, func(b map[string]any) {
			delete(entry(b), "inclusionPromise")
		}), repository},
		"changed inclusion proof": {nil, mutate(t, bundle, func(b map[string]any) {
			hashes := entry(b)["inclusionProof"].(map[string]any)["hashes"].([]any)
			raw, _ := base64.StdEncoding.DecodeString(hashes[0].(string))
			raw[0] ^= 1
			hashes[0] = base64.StdEncoding.EncodeToString(raw)
		}), repository},
		"changed checkpoint signature": {nil, mutate(t, bundle, func(b map[string]any) {
			checkpoint := entry(b)["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
			envelope := checkpoint["envelope"].(string)
			text, signature, _ := strings.Cut(envelope, "\n\n\u2014 rekor.sigstore.dev ")
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(signature, "\n"))
			raw[len(raw)-1] ^= 1
			checkpoint["envelope"] = text + "\n\n\u2014 rekor.sigstore.dev " + base64.StdEncoding.EncodeToString(raw) + "\n"
		}), repository},
		"checkpoint for another tree size": {nil, mutate(t, bundle, func(b map[string]any) {
			proof := entry(b)["inclusionProof"].(map[string]any)
			proof["treeSize"] = "1"
			proof["logIndex"] = "0"
		}), repository},
		"changed envelope signature": {nil, mutate(t, bundle, func(b map[string]any) {
			signature := b["dsseEnvelope"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
			raw, _ := base64.StdEncoding.DecodeString(signature["sig"].(string))
			raw[len(raw)-1] ^= 1
			signature["sig"] = base64.StdEncoding.EncodeToString(raw)
		}), repository},
		// npm's publish attestation is signed with the registry's key, not
		// a certificate: it names no publisher.
		"registry-key bundle": {nil, sigstoreFixture(t, "semver-7.8.6-publish.sigstore.json"), repository},
		"untrusted authority": {mutate(t, sigstoreFixture(t, "trusted_root.json"), func(r map[string]any) {
			authorities := r["certificateAuthorities"].([]any)
			r["certificateAuthorities"] = authorities[:1]
		}), bundle, repository},
		"untrusted log": {mutate(t, sigstoreFixture(t, "trusted_root.json"), func(r map[string]any) {
			tlogs := r["tlogs"].([]any)
			r["tlogs"] = tlogs[1:]
		}), bundle, repository},
	}
	for name, c := range refused {
		trusted := root
		if c.root != nil {
			if trusted, err = ParseSigstoreTrustedRoot(c.root); err != nil {
				t.Fatal(name, err)
			}
		}
		if _, err := VerifySigstoreBundle(trusted, c.bundle, c.identities); !errors.Is(err, ErrSigstoreBundle) {
			t.Fatal("verified a bundle with", name, err)
		}
	}
	for name, raw := range map[string]string{
		"not a trusted root": `{"mediaType": "application/json"}`,
		"no logs":            `{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", "certificateAuthorities": []}`,
	} {
		if _, err := ParseSigstoreTrustedRoot([]byte(raw)); !errors.Is(err, ErrSigstoreTrustedRoot) {
			t.Fatal("accepted a trusted root with", name, err)
		}
	}
}

// PyPI's PEP 740 provenance of sampleproject 4.0.0's wheel, which PyPI's
// trusted publishing attested from pypa/sampleproject's release workflow.
func TestPEP740AttestationVerifiesPyPIPublication(t *testing.T) {
	root, err := ParseSigstoreTrustedRoot(sigstoreFixture(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	var provenance struct {
		Bundles []struct {
			Attestations []PEP740Attestation `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(sigstoreFixture(t, "sampleproject-4.0.0-wheel.provenance.json"), &provenance); err != nil || len(provenance.Bundles) != 1 || len(provenance.Bundles[0].Attestations) != 1 {
		t.Fatal("provenance fixture", err)
	}
	attestation := provenance.Bundles[0].Attestations[0]
	repository := []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/pypa/sampleproject/"}}
	signature, err := VerifyPEP740Attestation(root, attestation, repository)
	if err != nil {
		t.Fatal(err)
	}
	var statement InTotoStatement
	if json.Unmarshal(signature.Payload, &statement) != nil || len(statement.Subject) != 1 || statement.Subject[0].Name != "sampleproject-4.0.0-py3-none-any.whl" ||
		statement.Subject[0].Digest["sha256"] != "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b" ||
		!strings.HasPrefix(signature.Subject, "https://github.com/pypa/sampleproject/.github/workflows/release.yml@") {
		t.Fatal("verified attestation", signature.Subject, statement)
	}
	if _, err := VerifyPEP740Attestation(root, attestation, []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/pypa/pip/"}}); !errors.Is(err, ErrSigstoreBundle) {
		t.Fatal("verified for another repository", err)
	}
	changed := attestation
	statementBytes, _ := base64.StdEncoding.DecodeString(changed.Envelope.Statement)
	changed.Envelope.Statement = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(statementBytes), "c23e447e", "c23e447f", 1)))
	if _, err := VerifyPEP740Attestation(root, changed, repository); !errors.Is(err, ErrSigstoreBundle) {
		t.Fatal("verified a changed statement", err)
	}
}

// Maven Central's Sigstore bundle of sigstore-java 2.4.0's jar, a message
// signature of the jar's SHA-256 that the project's release workflow made.
func TestSigstoreMessageSignatureVerifiesMavenCentralBundle(t *testing.T) {
	root, err := ParseSigstoreTrustedRoot(sigstoreFixture(t, "trusted_root.json"))
	if err != nil {
		t.Fatal(err)
	}
	bundle := sigstoreFixture(t, "sigstore-java-2.4.0.jar.sigstore.json")
	repository := []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/sigstore/sigstore-java/"}}
	signature, err := VerifySigstoreBundle(root, bundle, repository)
	if err != nil {
		t.Fatal(err)
	}
	if signature.MessageSHA256 != "4ebf3c3c6d42e63e3599349a57588a861e09f0cef3bc4d426012f63a4f4a50e0" || signature.Payload != nil ||
		!strings.HasPrefix(signature.Subject, "https://github.com/sigstore/sigstore-java/.github/workflows/") {
		t.Fatal("verified message signature", signature.MessageSHA256, signature.Subject)
	}
	for name, c := range map[string]struct {
		bundle     []byte
		identities []SigstoreIdentity
	}{
		"another repository": {bundle, []SigstoreIdentity{{Issuer: githubIssuer, SubjectPrefix: "https://github.com/sigstore/cosign/"}}},
		"another digest": {mutate(t, bundle, func(b map[string]any) {
			digest := b["messageSignature"].(map[string]any)["messageDigest"].(map[string]any)
			raw, _ := base64.StdEncoding.DecodeString(digest["digest"].(string))
			raw[0] ^= 1
			digest["digest"] = base64.StdEncoding.EncodeToString(raw)
		}), repository},
		"changed signature": {mutate(t, bundle, func(b map[string]any) {
			message := b["messageSignature"].(map[string]any)
			raw, _ := base64.StdEncoding.DecodeString(message["signature"].(string))
			raw[len(raw)-1] ^= 1
			message["signature"] = base64.StdEncoding.EncodeToString(raw)
		}), repository},
		"both an envelope and a message": {mutate(t, bundle, func(b map[string]any) {
			b["dsseEnvelope"] = map[string]any{"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": []any{map[string]any{"sig": "AA=="}}}
		}), repository},
	} {
		if _, err := VerifySigstoreBundle(root, c.bundle, c.identities); !errors.Is(err, ErrSigstoreBundle) {
			t.Fatal("verified a message signature with", name, err)
		}
	}
}
