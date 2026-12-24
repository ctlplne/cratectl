// SPDX-License-Identifier: BUSL-1.1
package scim

import (
	"testing"

	"ctlplne.dev/cratectl/internal/testarchive"
)

// Every input here comes from a client or a public source.
func FuzzUntrustedInput(f *testing.F) {
	testarchive.Fuzz(f,
		testarchive.Case{Name: `userName eq "a@example.test" and active eq true`, Body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"members[value eq \"1\"]","value":[{"value":"1"}]},{"op":"add","value":{"active":false}}]}`, Parse: func(t *testing.T, name string, body []byte) {
			filter, filterErr := ParseFilter(name)
			ops, patchErr := ParsePatch(body)
			for _, kind := range Kinds {
				if d, err := kind.Parse(body); err == nil {
					_ = kind.Check(d)
					_ = kind.Project(d, name, "")
					if filterErr == nil {
						_ = filter.Match(d)
					}
				}
				if patchErr == nil {
					_, _ = kind.Apply(Document{"userName": "a@example.test", "displayName": "a", "members": []any{map[string]any{"value": "1"}}}, ops)
				}
			}
		}})
}
