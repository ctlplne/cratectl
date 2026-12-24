// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/composer"
	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every stored path has one spelling, whichever format it belongs to.
func FuzzProxyPaths(f *testing.F) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	words := composer.Coordinate{Name: "acme/words", Version: "1.0.0"}
	testarchive.Fuzz(f,
		testarchive.Path(AnsibleProxyCatalogPath("acme", "words"), func(p string) (string, bool) {
			a, b, ok := ParseAnsibleProxyCatalogPath(p)
			if !ok {
				return "", false
			}
			return AnsibleProxyCatalogPath(a, b), true
		}),
		testarchive.Path(AnsibleProxyVersionPath("acme", "words", "1.0.0"), func(p string) (string, bool) {
			a, b, c, ok := ParseAnsibleProxyVersionPath(p)
			if !ok {
				return "", false
			}
			return AnsibleProxyVersionPath(a, b, c), true
		}),
		testarchive.Path(AnsibleSignaturePath("acme", "words", "1.0.0"), func(p string) (string, bool) {
			a, b, c, ok := ParseAnsibleSignaturePath(p)
			if !ok {
				return "", false
			}
			return AnsibleSignaturePath(a, b, c), true
		}),
		testarchive.Path(APKIndexPath("x86_64"), func(p string) (string, bool) {
			arch, ok := ParseAPKIndexPath(p)
			if !ok {
				return "", false
			}
			return APKIndexPath(arch), true
		}),
		testarchive.Path(ComposerCatalogPath("acme/words", false), func(p string) (string, bool) {
			name, dev, ok := ParseComposerCatalogPath(p)
			if !ok {
				return "", false
			}
			return ComposerCatalogPath(name, dev), true
		}),
		testarchive.Path(ComposerProxyArchivePath(words, digest), func(p string) (string, bool) {
			c, d, ok := ParseComposerProxyArchive(p)
			if !ok {
				return "", false
			}
			return ComposerProxyArchivePath(c, d), true
		}),
		testarchive.Path(ComposerProxyPinPath(words, digest), func(p string) (string, bool) {
			c, key, ok := ParseComposerProxyPin(p)
			if !ok {
				return "", false
			}
			return ComposerProxyPinPath(c, key), true
		}),
		testarchive.Path(ComposerProxyLocator(words, digest, true), func(p string) (string, bool) {
			c, key, first, ok := ParseComposerProxyLocator(p)
			if !ok {
				return "", false
			}
			return ComposerProxyLocator(c, key, first), true
		}),
		testarchive.Path(ConanProxySearchPath("words/*", true), func(p string) (string, bool) {
			pattern, fold, ok := ParseConanProxySearchPath(p)
			if !ok {
				return "", false
			}
			return ConanProxySearchPath(pattern, fold), true
		}),
		testarchive.Case{Name: "swift-catalog/acme/words", Parse: func(t *testing.T, name string, body []byte) {
			_, _, _, _ = ParseBazelProxyPath(name)
			_, _, _, _ = ParsePodProxyPath(name)
			_, _, _ = ParseConanProxyCatalogPath(name)
			_, _, _ = ParseCondaProxyPinnedPath(name)
			_, _, _, _ = ParseHFProxyPath(name)
			_, _, _ = ParseNPMAttestationsPath(name)
			_, _ = ParseNuGetProxyCoordinate(name)
			_, _, _ = ParsePuppetProxyFilePath(name)
			_, _ = ParseSkillsProxyCatalogPath(name)
			_, _ = ParseSwiftProxyCatalogPath(name)
			_, _, _, _ = ParseTerraformProxyCatalogPath(name)
			_, _, _ = ParseSelector(name)
		}})
}

// Inventories, exploitability statements and stored catalogs.
func FuzzSupplyChainDocuments(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Body: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"words","packages":[{"name":"base","SPDXID":"SPDXRef-a","versionInfo":"1.0.0","licenseConcluded":"MIT","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/base@1.0.0"}]}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-a","relationshipType":"DESCRIBES"}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _, _, _ = ParseSBOM(body) }},
		testarchive.Case{Body: `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"base","version":"1.0.0","purl":"pkg:npm/base@1.0.0","licenses":[{"license":{"id":"MIT"}}],"components":[]}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _, _, _ = ParseSBOM(body) }},
		testarchive.Case{Body: `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","spdxId":"urn:a","name":"base","software_packageVersion":"1.0.0","software_packageUrl":"pkg:npm/base@1.0.0"}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _, _, _ = ParseSBOM(body) }},
		testarchive.Case{Body: `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/a","author":"a","timestamp":"2026-12-24T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:npm/base@1.0.0"}],"status":"not_affected","justification":"component_not_present"}]}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseOpenVEX(body) }},
		testarchive.Case{Body: `{"count":1,"items":[{"count":1,"items":[{"catalogEntry":{"id":"words","version":"1.0.0"},"packageContent":"https://example.test/a"}]}]}`, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = decodeNuGetProxyCatalog(t.Context(), body, "words", "https://example.test/", 100, 1<<20)
			_, _ = decodeNuGetRegistration(body, "words", "https://example.test/", 100, 1<<20)
			_, _ = decodeGoModuleCatalog(body)
			_, _ = DecodeHFProxyCatalog(body)
		}})
}
