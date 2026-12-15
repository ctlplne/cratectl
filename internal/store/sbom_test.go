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
