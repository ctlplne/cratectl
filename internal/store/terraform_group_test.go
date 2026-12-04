// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/tfmodule"
)

// Terraform group owner keys are canonical lowercase path prefixes, so an
// explicit owner matches a module or provider type whatever case a client
// used, and a namespace prefix selects every module in it.
func TestTerraformGroupKeysAreCanonicalPathPrefixes(t *testing.T) {
	address, ok := tfmodule.ParseAddress("Example", "Words", "NULL")
	if !ok {
		t.Fatal("address")
	}
	if got := TerraformModuleGroupKey(address); got != "modules/example/words/null/" {
		t.Fatal("module key", got)
	}
	group := Repository{Mode: "group", Settings: RepositorySettings{Members: []string{"a", "b"},
		NamespaceOwners: map[string]string{"modules/example/": "b", TerraformProviderGroupKey("Widget"): "b"}}}
	if got := MembersForPath(group, TerraformModuleGroupKey(address)); len(got) != 1 || got[0] != "b" {
		t.Fatal("namespace prefix owner", got)
	}
	if got := MembersForPath(group, TerraformProviderGroupKey("widget")); len(got) != 1 || got[0] != "b" {
		t.Fatal("provider type owner", got)
	}
	if got := MembersForPath(group, TerraformProviderGroupKey("gadget")); len(got) != 2 {
		t.Fatal("unowned provider type", got)
	}
}
