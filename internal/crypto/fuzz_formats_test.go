// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Keys, certificates, signatures and envelopes come from clients, sources and
// policies. No input may stop the server, and with the key held fixed no
// signature may stand for a message that its owner did not sign.
func FuzzSignatureFormats(f *testing.F) {
	seed := func(name string) string { return testarchive.Seed(f, name) }
	pgpKey, message := seed("openpgp/rsa-key.asc"), seed("openpgp/SHA256SUMS")
	stampRoot, stamped := seed("timestamp/owned-root.pem"), seed("timestamp/message.txt")
	cmsRoot, cmsDigest := seed("swiftpm-cms/root.pem"), strings.Fields(seed("swiftpm-cms/archive.sha256"))[0]
	trusted, err := ParseSigstoreTrustedRoot([]byte(seed("sigstore/trusted_root.json")))
	if err != nil {
		f.Fatal(err)
	}
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	identities := []SigstoreIdentity{{Issuer: "https://token.actions.githubusercontent.com", SubjectPrefix: "https://github.com/"}}
	const jwt = "eyJhbGciOiJFUzI1NiJ9.eyJhIjoxfQ.AAAA"
	// The seeds must verify, or the checks below would prove nothing.
	if _, err := VerifyOpenPGPDetached([]byte(pgpKey), []byte(seed("openpgp/rsa.sig.asc")), []byte(message)); err != nil {
		f.Fatal(err)
	}
	if _, err := VerifyRFC3161Timestamp([]byte(seed("timestamp/owned.token")), []byte(stamped), []string{stampRoot}); err != nil {
		f.Fatal(err)
	}
	if _, err := VerifyDetachedCMS([]byte(seed("swiftpm-cms/archive.cms")), cmsDigest, []string{cmsRoot}, at); err != nil {
		f.Fatal(err)
	}
	if _, err := VerifySigstoreBundle(trusted, []byte(seed("sigstore/semver-7.8.6-provenance.sigstore.json")), identities); err != nil {
		f.Fatal(err)
	}
	testarchive.Fuzz(f,
		testarchive.Case{Name: message, Body: seed("openpgp/rsa.sig.asc"), Parse: func(t *testing.T, name string, body []byte) {
			if _, err := VerifyOpenPGPDetached([]byte(pgpKey), body, []byte(name)); err == nil && name != message {
				t.Fatal("a signature stands for another message")
			}
		}},
		testarchive.Case{Name: message, Body: pgpKey, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = VerifyOpenPGPDetached(body, []byte(name), []byte(message))
			_, _ = parseDetachedSignature([]byte(name))
		}},
		testarchive.Case{Name: stamped, Body: seed("timestamp/owned.token"), Parse: func(t *testing.T, name string, body []byte) {
			if _, err := VerifyRFC3161Timestamp(body, []byte(name), []string{stampRoot}); err == nil && name != stamped {
				t.Fatal("a timestamp stands for another message")
			}
		}},
		testarchive.Case{Name: cmsDigest, Body: seed("swiftpm-cms/archive.cms"), Parse: func(t *testing.T, name string, body []byte) {
			if _, err := VerifyDetachedCMS(body, name, []string{cmsRoot}, at); err == nil && name != cmsDigest {
				t.Fatal("a signature stands for another archive")
			}
		}},
		testarchive.Case{Name: cmsRoot, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParseTrustedCertificates([]string{name, string(body)})
			_, _ = ParseRevocationLists([]string{name, string(body)})
			_, _ = ParseTrustedKey(name)
			_, _ = ParseNPMRegistryKey(name)
			_ = VerifyNPMRegistrySignature("a", "1.0.0", "sha512-x", string(body), name)
			_ = VerifyHexSignature([]byte(name), body, body)
			_, _ = VerifyGemSignatures([]string{name}, map[string][]byte{"data.tar.gz": body}, map[string][]byte{"data.tar.gz": body}, []string{cmsRoot}, at)
		}},
		testarchive.Case{Name: digest, Body: seed("sigstore/conformance/happy-path-v0.3/bundle.sigstore.json"), Parse: func(t *testing.T, name string, body []byte) {
			_, _ = VerifySigstoreBundle(trusted, body, identities)
			_, _, _ = VerifyBundleCertificate(body, []string{cmsRoot}, []string{"a@example.test"}, digest, at)
			_, _, _ = VerifyBundleStatement(body, []string{name}, digest)
		}},
		testarchive.Case{Body: seed("sigstore/semver-7.8.6-provenance.sigstore.json"), Parse: func(t *testing.T, name string, body []byte) { _, _ = VerifySigstoreBundle(trusted, body, identities) }},
		testarchive.Case{Body: seed("sigstore/trusted_root.json"), Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseSigstoreTrustedRoot(body) }},
		testarchive.Case{Name: jwt, Body: `{"payload":"e30","protected":"e30","header":{"x5c":["AAAA"]},"signature":"AAAA"}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = VerifyJWT(name, []string{string(body)})
			_, _ = VerifyNotationJWS(body, []string{cmsRoot}, nil, []string{stampRoot})
		}},
		testarchive.Case{Name: "MEUCIQ==", Body: `{"critical":{"identity":{"docker-reference":"a"},"image":{"docker-manifest-digest":"sha256:a"},"type":"cosign container image signature"},"optional":null}`, Parse: func(t *testing.T, name string, body []byte) {
			signer := LegacySigner{Roots: []string{cmsRoot}, Identities: []string{"a@example.test"}, At: at}
			_, _, _ = VerifySimpleSigning(body, name, cmsRoot, "", signer, "sha256:"+digest)
			_, _, _, _ = VerifyEnvelopeStatement(body, cmsRoot, "", signer, digest)
		}},
		testarchive.Case{Body: "\xa3\x01\x02\x03&\x20\x01", Parse: func(t *testing.T, name string, body []byte) { _, _ = decodeCBOR(body) }},
		testarchive.Case{Name: "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8", Body: "go.sum database tree\n1\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n\u2014 sum.golang.org Az3grg==\n", Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseGoSumDBCheckpoint(name, body) }},
		testarchive.Case{Name: "acme", Body: `{"tenant":"acme","sequence":1}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = VerifyJournalExport(t.Context(), bytes.NewReader(body), JournalAnchor{Tenant: name}, JournalAnchor{Tenant: name, Sequence: 1, Hash: digest}, 1<<20)
		}})
}
