// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Request paths, queries and documents of several protocols.
func FuzzProtocolInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Name: "team/words/manifests/1.0.0", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = parseOCIPath(name)
			_, _ = parseNuGetRegistration(name)
		}},
		testarchive.Case{Body: `{"objects":[{"package":{"name":"words","version":"1.0.0","description":"Words","date":"2026-12-01T00:00:00Z"}}],"total":1}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = parseNPMRemoteSearch(body, 20)
		}},
		testarchive.Case{Body: `{"crates":[{"name":"words","max_version":"1.0.0","description":"Words","yanked":false}],"meta":{"total":1}}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = parseCargoRemoteSearch(body, 20)
		}},
		testarchive.Case{Name: "n=10&last=words", Parse: func(t *testing.T, name string, body []byte) {
			_, _ = parseOCIPage(name, "tags", 100)
			_, _ = parseOCIPage(name, "referrers", 100)
			_, _ = parseComposerSearch(name, false)
			_, _ = parseComposerSearch(name, true)
		}},
		testarchive.Case{Body: `{"keys":[{"expires":null,"keyid":"SHA256:a","keytype":"ecdsa-sha2-nistp256","scheme":"ecdsa-sha2-nistp256","key":"AAAA"}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = parseNPMKeys(body) }},
		testarchive.Case{Body: `{"attestations":[{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","dsseEnvelope":{"payload":"e30","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AAAA"}]}}}]}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = parseNPMAttestations(body, "words", "1.0.0", "sha512-AAAA")
		}},
		testarchive.Case{Body: `{"versions":["1.0.0","2.0.0-beta"]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = parseNuGetProxyVersions(t.Context(), body, 100) }},
		testarchive.Case{Body: "<?xml version='1.0'?><methodCall><methodName>search</methodName><params><param><value><struct><member><name>name</name><value><array><data><value><string>words</string></value></data></array></value></member></struct></value></param><param><value><string>or</string></value></param></params></methodCall>", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _ = decodePythonSearch(bytes.NewReader(body))
		}},
		testarchive.Case{Body: `{"expected_revision":1,"reason":"a","dry_run":true}`, Parse: func(t *testing.T, name string, body []byte) {
			var input struct {
				ExpectedRevision int64  `json:"expected_revision"`
				Reason           string `json:"reason"`
				DryRun           bool   `json:"dry_run"`
			}
			_ = decodeManagement(body, &input)
			_, _ = decodeLegacyChecksumReview(body)
			_, _ = decodeGoRequirementRequest(body)
		}})
}
