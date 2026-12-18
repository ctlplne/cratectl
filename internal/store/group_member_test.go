// SPDX-License-Identifier: BUSL-1.1
package store

import "testing"

// Groups whose formats serve hosted members only refuse a proxy member when
// configured; formats with proxy members accept one. Nested groups and other
// formats are always refused.
func TestValidGroupMemberRefusesProxiesWhereGroupsServeHostedOnly(t *testing.T) {
	for _, format := range []string{"apt", APKFormat, ChefFormat, HexFormat, NixFormat, OPKGFormat, RPMFormat, VagrantFormat} {
		group := Repository{Format: format, Mode: "group"}
		if validGroupMember(group, Repository{Format: format, Mode: "proxy"}) {
			t.Fatal("proxy member accepted by a hosted-only group", format)
		}
		if !validGroupMember(group, Repository{Format: format, Mode: "hosted"}) {
			t.Fatal("hosted member refused", format)
		}
	}
	for _, format := range []string{"npm", "pypi", "maven", AnsibleFormat, PubFormat, PuppetFormat, RubyGemsFormat, HelmFormat, TerraformFormat, ConanFormat, SwiftFormat, CocoaPodsFormat} {
		if !validGroupMember(Repository{Format: format, Mode: "group"}, Repository{Format: format, Mode: "proxy"}) {
			t.Fatal("proxy member refused", format)
		}
	}
	if validGroupMember(Repository{Format: "npm", Mode: "group"}, Repository{Format: "npm", Mode: "group"}) ||
		validGroupMember(Repository{Format: "npm", Mode: "group"}, Repository{Format: "pypi", Mode: "hosted"}) {
		t.Fatal("nested group or other format accepted")
	}
}
