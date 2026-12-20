// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"
)

// Both SBOM formats normalize to the same components; anything else is
// refused.
func TestParseSBOMFormats(t *testing.T) {
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-DOCUMENT","name":"app"},
 {"SPDXID":"SPDXRef-a","name":"lodash","versionInfo":"4.17.20","licenseConcluded":"MIT","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.20"}]}]}`
	format, spec, components, err := ParseSBOM([]byte(spdx))
	if err != nil || format != "spdx" || spec != "SPDX-2.3" || len(components) != 1 || components[0].PURL != "pkg:npm/lodash@4.17.20" || components[0].Licenses[0] != "MIT" {
		t.Fatal("spdx", format, spec, components, err)
	}
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}],
 "components":[{"name":"inner","version":"1.0","purl":"pkg:npm/inner@1.0","licenses":[{"expression":"MIT OR Apache-2.0"}]}]}]}`
	format, _, components, err = ParseSBOM([]byte(cdx))
	if err != nil || format != "cyclonedx" || len(components) != 2 || components[0].Licenses[0] != "MIT OR Apache-2.0" {
		t.Fatal("cyclonedx", format, components, err)
	}
	for _, bad := range []string{``, `{}`, `{"spdxVersion":"SPDX-3.0"}`, `{"bomFormat":"CycloneDX","specVersion":"2.0"}`, `not json`, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":` + strings.Repeat(`[`, 10) + `}`} {
		if _, _, _, err := ParseSBOM([]byte(bad)); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// An SPDX 3.0 JSON-LD graph, as stock syft writes it, normalizes to the same
// components: packages with versions, package URLs and their concluded, else
// declared, licenses through relationships; the scanned source is not one.
func TestParseSPDX3Graphs(t *testing.T) {
	spdx3 := `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[
 {"@id":"_:CreationInfo-1","type":"CreationInfo","specVersion":"3.0.1","created":"2026-12-20T00:00:00Z"},
 {"type":"software_Package","spdxId":"SPDXRef:DocumentRoot-Directory-app","name":"app","software_primaryPurpose":"file"},
 {"type":"software_Package","spdxId":"SPDXRef:Package-npm-app","name":"app","software_packageVersion":"1.0.0","software_packageUrl":"pkg:npm/app@1.0.0"},
 {"type":"software_Package","spdxId":"SPDXRef:Package-npm-lodash","name":"lodash","software_packageVersion":"4.17.20","software_packageUrl":"pkg:npm/lodash@4.17.20"},
 {"type":"software_Package","spdxId":"SPDXRef:Package-npm-left","name":"left","software_packageVersion":"1.3.0",
  "externalIdentifier":[{"type":"ExternalIdentifier","externalIdentifierType":"cpe23","identifier":"cpe:2.3:a:left:left:1.3.0"},{"type":"ExternalIdentifier","externalIdentifierType":"packageUrl","identifier":"pkg:npm/left@1.3.0"}]},
 {"type":"expandedlicensing_ListedLicense","spdxId":"SPDXRef:ListedLicense-1","name":"MIT"},
 {"type":"expandedlicensing_ListedLicense","spdxId":"https://spdx.org/licenses/GPL-3.0-only","name":"GNU General Public License v3.0 only"},
 {"type":"simplelicensing_LicenseExpression","spdxId":"SPDXRef:Expression-1","simplelicensing_licenseExpression":"MIT OR Apache-2.0"},
 {"type":"expandedlicensing_IndividualLicensingInfo","spdxId":"https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"},
 {"type":"Relationship","spdxId":"SPDXRef:R1","from":"SPDXRef:Package-npm-lodash","relationshipType":"hasConcludedLicense","to":["https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense"]},
 {"type":"Relationship","spdxId":"SPDXRef:R2","from":"SPDXRef:Package-npm-lodash","relationshipType":"hasDeclaredLicense","to":["SPDXRef:ListedLicense-1"]},
 {"type":"Relationship","spdxId":"SPDXRef:R3","from":"SPDXRef:Package-npm-left","relationshipType":"hasConcludedLicense","to":["https://spdx.org/licenses/GPL-3.0-only"]},
 {"type":"Relationship","spdxId":"SPDXRef:R4","from":"SPDXRef:Package-npm-app","relationshipType":"hasDeclaredLicense","to":["SPDXRef:Expression-1"]},
 {"type":"Relationship","spdxId":"SPDXRef:R5","from":"SPDXRef:Package-npm-app","relationshipType":"dependsOn","to":["SPDXRef:Package-npm-lodash"]},
 {"type":"software_Sbom","spdxId":"SPDXRef:SBOM-1","rootElement":["SPDXRef:DocumentRoot-Directory-app"]}]}`
	format, spec, components, err := ParseSBOM([]byte(spdx3))
	if err != nil || format != "spdx" || spec != "SPDX-3.0.1" || len(components) != 3 {
		t.Fatal("spdx 3.0", format, spec, components, err)
	}
	want := map[string]string{"pkg:npm/app@1.0.0": "MIT OR Apache-2.0", "pkg:npm/lodash@4.17.20": "MIT", "pkg:npm/left@1.3.0": "GPL-3.0-only"}
	for _, c := range components {
		if len(c.Licenses) != 1 || c.Licenses[0] != want[c.PURL] {
			t.Fatal("component", c)
		}
	}
	for name, bad := range map[string]string{
		"another context":     `{"@context":"https://example.test/context.jsonld","@graph":[{"type":"CreationInfo","specVersion":"3.0.1"}]}`,
		"no creation info":    `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"software_Package","name":"x"}]}`,
		"SPDX 2 spec":         `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[{"type":"CreationInfo","specVersion":"2.3"}]}`,
		"empty graph":         `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`,
		"graph not a list":    `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":{"type":"CreationInfo"}}`,
		"context list of one": `{"@context":["https://example.test/a.jsonld"],"@graph":[{"type":"CreationInfo","specVersion":"3.0.1"}]}`,
	} {
		if _, _, _, err := ParseSBOM([]byte(bad)); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, spec, _, err := ParseSBOM([]byte(`{"@context":["https://spdx.org/rdf/3.0.0/spdx-context.jsonld"],"@graph":[{"type":"CreationInfo","specVersion":"3.0.0"}]}`)); err != nil || spec != "SPDX-3.0.0" {
		t.Fatal("a context list naming SPDX 3.0.0", spec, err)
	}
}
