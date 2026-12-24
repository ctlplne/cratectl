// SPDX-License-Identifier: BUSL-1.1
package csel

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f, testarchive.Case{Name: "org/example/app/1.0/app-1.0.jar", Body: `format == "maven" and coordinate.groupId =^ "org.example"`, Parse: func(t *testing.T, name string, body []byte) {
		_, _ = Parse(string(body), nil)
		_, _ = Parse(string(body), map[string]bool{"format": true, "path": true, "coordinate.groupId": true})
	}})
}
