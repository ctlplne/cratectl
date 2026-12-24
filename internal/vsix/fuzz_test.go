// SPDX-License-Identifier: BUSL-1.1
package vsix

import (
	"bytes"
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	c := Coordinate{ID: "acme.words", Version: "1.0.0"}
	const manifest = `{"name":"words","publisher":"acme","version":"1.0.0","engines":{"vscode":"^1.80.0"},"extensionDependencies":["acme.base"]}`
	const description = `<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata><Identity Language="en-US" Id="words" Version="1.0.0" Publisher="acme"/></Metadata><Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation><Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json"/></Assets></PackageManifest>`
	const types = `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension=".json" ContentType="application/json"/></Types>`
	packaged := func(manifest, description, types, name string) []byte {
		return testarchive.Zip([2]string{PackageManifest, manifest}, [2]string{"extension.vsixmanifest", description}, [2]string{"[Content_Types].xml", types}, [2]string{name, "inert"})
	}
	inspect := func(t *testing.T, raw []byte) {
		_, _, _ = Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), c)
	}
	testarchive.Fuzz(f,
		testarchive.Case{Name: "extension/words.js", Body: manifest, Parse: func(t *testing.T, name string, body []byte) {
			_, _ = ParsePath(name)
			_ = ValidID(name)
			inspect(t, packaged(string(body), description, types, name))
		}},
		testarchive.Case{Body: description, Parse: func(t *testing.T, name string, body []byte) {
			inspect(t, packaged(manifest, string(body), types, "a"))
		}},
		testarchive.Case{Body: types, Parse: func(t *testing.T, name string, body []byte) {
			inspect(t, packaged(manifest, description, string(body), "a"))
		}},
		testarchive.Case{Body: string(testarchive.Zip([2]string{"extension/package.json", manifest})), Parse: func(t *testing.T, name string, body []byte) { inspect(t, body) }},
		testarchive.Case{Body: `{"filters":[{"criteria":[{"filterType":8,"value":"Microsoft.VisualStudio.Code"},{"filterType":7,"value":"acme.words"}],"pageNumber":1,"pageSize":10,"sortBy":0,"sortOrder":0}],"assetTypes":[],"flags":950}`, Parse: func(t *testing.T, name string, body []byte) { _, _ = ParseQuery(body) }})
}
