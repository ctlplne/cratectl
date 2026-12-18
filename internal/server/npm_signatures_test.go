// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

func npmSignatureRepository() store.Repository {
	return store.Repository{Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://registry.example/npm/", Networks: []string{"0.0.0.0/0"}}}}
}

func npmSignedDocument(dist map[string]any) []byte {
	version := map[string]any{"name": "@scope/pkg", "version": "1.0.0", "dist": dist}
	b, _ := json.Marshal(map[string]any{"name": "@scope/pkg", "versions": map[string]any{"1.0.0": version}, "dist-tags": map[string]string{"latest": "1.0.0"}})
	return b
}

func npmSignedDist(integrity string) map[string]any {
	return map[string]any{"tarball": "https://registry.example/npm/@scope/pkg/-/pkg-1.0.0.tgz", "integrity": integrity, "shasum": "unused", "fileCount": 3,
		"signatures":   []any{map[string]any{"keyid": "SHA256:fixture-key", "sig": "AAAAAAAA", "note": "dropped"}},
		"attestations": map[string]any{"url": "https://registry.example/npm/-/npm/v1/attestations/@scope%2fpkg@1.0.0", "provenance": map[string]any{"predicateType": "https://slsa.dev/provenance/v1"}, "note": "dropped"}}
}

// A proxy keeps a version's registry signatures and attestations link in its
// descriptor, exactly as the registry listed them and nothing else, only
// while it serves the integrity they cover.
func TestNPMCatalogKeepsRegistrySignaturesAndAttestationsLink(t *testing.T) {
	s := New(nil, nil, "https://local.example")
	repo := npmSignatureRepository()
	integrity := crypt.Integrity([]byte("fixture"))
	_, sources, e := s.parseNPMCatalog(npmSignedDocument(npmSignedDist(integrity)), "@scope/pkg", repo)
	if e != nil || len(sources) != 1 {
		t.Fatal(e)
	}
	var pkg struct {
		Dist map[string]any `json:"dist"`
	}
	if json.Unmarshal(sources[0].Package, &pkg) != nil {
		t.Fatal("descriptor package")
	}
	encoded, _ := json.Marshal(pkg.Dist)
	want := `{"attestations":{"provenance":{"predicateType":"https://slsa.dev/provenance/v1"},"url":"https://registry.example/npm/-/npm/v1/attestations/@scope%2fpkg@1.0.0"},` +
		`"integrity":"` + integrity + `","signatures":[{"keyid":"SHA256:fixture-key","sig":"AAAAAAAA"}]}`
	if string(encoded) != want {
		t.Fatal("kept dist", string(encoded))
	}
	if link := npmAttestationsLink(sources[0].Package); link != "https://registry.example/npm/-/npm/v1/attestations/@scope%2fpkg@1.0.0" {
		t.Fatal("attestations link", link)
	}
	// The descriptor's identity covers what it serves.
	changed := npmSignedDist(integrity)
	changed["signatures"] = []any{map[string]any{"keyid": "SHA256:fixture-key", "sig": "BBBBBBBB"}}
	if _, other, e := s.parseNPMCatalog(npmSignedDocument(changed), "@scope/pkg", repo); e != nil || other[0].Key == sources[0].Key {
		t.Fatal("other signatures kept the same descriptor", e)
	}
	// Integrity cratectl does not serve verbatim drops both fields.
	multi := npmSignedDist(integrity + " " + "sha1-" + base64.StdEncoding.EncodeToString(make([]byte, 20)))
	if _, dropped, e := s.parseNPMCatalog(npmSignedDocument(multi), "@scope/pkg", repo); e != nil || len(npmKeptSignatureFields(dropped[0].Package)) != 0 {
		t.Fatal("signatures over another integrity string were kept", e)
	}
	for name, mutate := range map[string]func(map[string]any){
		"signatures not a list":   func(d map[string]any) { d["signatures"] = map[string]any{} },
		"signature without keyid": func(d map[string]any) { d["signatures"] = []any{map[string]any{"sig": "AAAA"}} },
		"signature not base64":    func(d map[string]any) { d["signatures"] = []any{map[string]any{"keyid": "k", "sig": "not base64!"}} },
		"too many signatures":     func(d map[string]any) { d["signatures"] = make([]any, maxNPMSignatures+1) },
		"attestations not a map":  func(d map[string]any) { d["attestations"] = "https://registry.example/npm/x" },
		"attestations elsewhere": func(d map[string]any) {
			d["attestations"] = map[string]any{"url": "https://evil.example/-/npm/v1/attestations/x@1.0.0"}
		},
		"attestations with userinfo": func(d map[string]any) {
			d["attestations"] = map[string]any{"url": "https://user:pass@registry.example/npm/-/npm/v1/attestations/x@1.0.0"}
		},
		"predicate not text": func(d map[string]any) {
			d["attestations"] = map[string]any{"url": "https://registry.example/npm/a", "provenance": map[string]any{"predicateType": 1}}
		},
	} {
		dist := npmSignedDist(integrity)
		mutate(dist)
		if _, _, e := s.parseNPMCatalog(npmSignedDocument(dist), "@scope/pkg", repo); e == nil {
			t.Fatal("accepted", name)
		}
	}
}

func npmStatement(name, digest, predicate string) string {
	statement, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate, "predicate": map[string]any{},
		"subject": []any{map[string]any{"name": name, "digest": map[string]string{"sha512": digest}}}})
	return base64.StdEncoding.EncodeToString(statement)
}

func npmAttestationDocument(payload, payloadType, predicate string, signatures int) []byte {
	sigs := []any{}
	for n := 0; n < signatures; n++ {
		sigs = append(sigs, map[string]any{"keyid": "", "sig": "AAAA"})
	}
	bundle := map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": map[string]any{"certificate": map[string]any{"rawBytes": "AAAA"}},
		"dsseEnvelope": map[string]any{"payload": payload, "payloadType": payloadType, "signatures": sigs}}
	b, _ := json.Marshal(map[string]any{"attestations": []any{map[string]any{"predicateType": predicate, "bundle": bundle, "signedAccessSignatureUrl": "https://storage.example/attestation"}}})
	return b
}

// Attestations are kept only when every statement names this version's
// package URL and its tarball's sha512 digest; their bundles are kept
// verbatim and nothing else of the upstream document is.
func TestNPMAttestationsBindToTheVersionAndTarball(t *testing.T) {
	const predicate = "https://slsa.dev/provenance/v1"
	integrity := crypt.Integrity([]byte("fixture"))
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(integrity, "sha512-"))
	digest := hex.EncodeToString(raw)
	purl := npmPackageURL("@scope/pkg", "1.0.0")
	if purl != "pkg:npm/%40scope/pkg@1.0.0" || npmPackageURL("pkg", "2.0.0") != "pkg:npm/pkg@2.0.0" {
		t.Fatal("package URL", purl)
	}
	document := npmAttestationDocument(npmStatement(purl, digest, predicate), "application/vnd.in-toto+json", predicate, 1)
	kept, e := parseNPMAttestations(document, "@scope/pkg", "1.0.0", integrity)
	if e != nil || bytes.Contains(kept, []byte("signedAccessSignatureUrl")) {
		t.Fatal("kept attestations", e, string(kept))
	}
	var upstreamDoc, keptDoc struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if json.Unmarshal(document, &upstreamDoc) != nil || json.Unmarshal(kept, &keptDoc) != nil || len(keptDoc.Attestations) != 1 ||
		!bytes.Equal(keptDoc.Attestations[0].Bundle, upstreamDoc.Attestations[0].Bundle) {
		t.Fatal("bundle changed", string(kept))
	}
	for name, mismatch := range map[string][]byte{
		"other version":   npmAttestationDocument(npmStatement(npmPackageURL("@scope/pkg", "1.0.1"), digest, predicate), "application/vnd.in-toto+json", predicate, 1),
		"other package":   npmAttestationDocument(npmStatement(npmPackageURL("pkg", "1.0.0"), digest, predicate), "application/vnd.in-toto+json", predicate, 1),
		"other tarball":   npmAttestationDocument(npmStatement(purl, strings.Repeat("0", 128), predicate), "application/vnd.in-toto+json", predicate, 1),
		"other predicate": npmAttestationDocument(npmStatement(purl, digest, "https://example/other"), "application/vnd.in-toto+json", predicate, 1),
	} {
		if _, e := parseNPMAttestations(mismatch, "@scope/pkg", "1.0.0", integrity); !errors.Is(e, errNPMAttestationBinding) {
			t.Fatal("bound", name, e)
		}
	}
	if _, e := parseNPMAttestations(document, "@scope/pkg", "1.0.0", "sha1-"+base64.StdEncoding.EncodeToString(make([]byte, 20))); !errors.Is(e, errNPMAttestationBinding) {
		t.Fatal("bound without a sha512 integrity", e)
	}
	for name, malformed := range map[string][]byte{
		"payload not base64": npmAttestationDocument("not base64!", "application/vnd.in-toto+json", predicate, 1),
		"other payload type": npmAttestationDocument(npmStatement(purl, digest, predicate), "text/plain", predicate, 1),
		"unsigned envelope":  npmAttestationDocument(npmStatement(purl, digest, predicate), "application/vnd.in-toto+json", predicate, 0),
		"no attestations":    []byte(`{"attestations":[]}`),
		"trailing data":      append(append([]byte{}, document...), []byte(" {}")...),
		"not json":           []byte("<html>"),
		"over budget":        append(append([]byte{}, document...), bytes.Repeat([]byte(" "), maxNPMAttestationsBytes)...),
	} {
		if _, e := parseNPMAttestations(malformed, "@scope/pkg", "1.0.0", integrity); e == nil || errors.Is(e, errNPMAttestationBinding) {
			t.Fatal("malformed accepted or misreported", name, e)
		}
	}
}

func TestNPMKeysKeepTheRegistryShape(t *testing.T) {
	document := `{"keys":[{"expires":"2025-01-29T00:00:00.000Z","keyid":"SHA256:old","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"AAAA"},` +
		`{"expires":null,"keyid":"SHA256:new","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"AAAA","extra":true}]}`
	keys, e := parseNPMKeys([]byte(document))
	if e != nil || len(keys) != 2 {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(map[string]any{"keys": keys})
	if !bytes.Contains(encoded, []byte(`"expires":null,"keyid":"SHA256:new"`)) || bytes.Contains(encoded, []byte("extra")) {
		t.Fatal("keys", string(encoded))
	}
	many := make([]string, maxNPMKeys+1)
	for n := range many {
		many[n] = `{"expires":null,"keyid":"SHA256:k` + strings.Repeat("x", n) + `","keytype":"t","scheme":"s","key":"AAAA"}`
	}
	for name, bad := range map[string]string{
		"duplicate keyid": `{"keys":[{"keyid":"SHA256:k","keytype":"t","scheme":"s","key":"AAAA"},{"keyid":"SHA256:k","keytype":"t","scheme":"s","key":"AAAA"}]}`,
		"bad expiry":      `{"keys":[{"expires":"soon","keyid":"SHA256:k","keytype":"t","scheme":"s","key":"AAAA"}]}`,
		"key not base64":  `{"keys":[{"keyid":"SHA256:k","keytype":"t","scheme":"s","key":"not base64!"}]}`,
		"missing scheme":  `{"keys":[{"keyid":"SHA256:k","keytype":"t","key":"AAAA"}]}`,
		"no keys":         `{"keys":[]}`,
		"too many keys":   `{"keys":[` + strings.Join(many, ",") + `]}`,
	} {
		if _, e := parseNPMKeys([]byte(bad)); e == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestNPMAttestationsPathNamesTheDescriptor(t *testing.T) {
	key := crypt.Digest([]byte("descriptor"))
	for _, name := range []string{"pkg", "@scope/pkg"} {
		if got, gotKey, ok := store.ParseNPMAttestationsPath(store.NPMAttestationsPath(name, key)); !ok || got != name || gotKey != key {
			t.Fatal("round trip", name, got, gotKey)
		}
	}
	for _, p := range []string{"npm-attestations/pkg/" + strings.ToUpper(key), "npm-attestations/" + key, "npm-catalog/pkg", "npm-attestations/pkg/abc"} {
		if _, _, ok := store.ParseNPMAttestationsPath(p); ok {
			t.Fatal("parsed", p)
		}
	}
	s := New(nil, nil, "https://local.example")
	if got := s.npmAttestationsURL("npmjs", "@scope/pkg", "1.0.0"); got != "https://local.example/npm/npmjs/-/npm/v1/attestations/@scope%2fpkg@1.0.0" {
		t.Fatal("local link", got)
	}
}
