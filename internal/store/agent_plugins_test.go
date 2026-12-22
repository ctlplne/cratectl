// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/upstream"
)

func TestAgentPluginRepositoryConstraints(t *testing.T) {
	hosted := Repository{Name: "plugins", Format: AgentPluginsFormat}
	if err := ValidateRepository(&hosted); err != nil {
		t.Fatal(err)
	}
	reserved := hosted
	reserved.Name = "api"
	if ValidateRepository(&reserved) == nil {
		t.Fatal("reserved name")
	}
	group := Repository{Name: "team", Format: AgentPluginsFormat, Mode: "group", Settings: RepositorySettings{Members: []string{"plugins"}, NamespaceOwners: map[string]string{"tools/": "plugins"}}}
	if err := ValidateRepository(&group); err != nil || !validGroupMember(group, hosted) {
		t.Fatal(err)
	}
	for _, prefix := range []string{"tools/1.0.0/", "Wrong/", "two--dashes/"} {
		group.Settings.NamespaceOwners = map[string]string{prefix: "plugins"}
		if ValidateRepository(&group) == nil {
			t.Fatal("owner", prefix)
		}
	}
	remote := hosted
	remote.Mode, remote.Settings.Upstream = "proxy", &upstream.Config{URL: "https://gallery.example/artifactory/team/", Networks: []string{"0.0.0.0/0"}}
	if err := ValidateRepository(&remote); err != nil || !remote.Settings.Cache.RequireChecksum {
		t.Fatal("proxy", err)
	}
	insecure := hosted
	insecure.Mode, insecure.Settings.Upstream = "proxy", &upstream.Config{URL: "http://gallery.example/artifactory/team/", Networks: []string{"0.0.0.0/0"}}
	if ValidateRepository(&insecure) == nil {
		t.Fatal("a marketplace over plain HTTP")
	}
	if validGroupMember(group, remote) || validGroupMember(group, group) {
		t.Fatal("unimplemented group membership")
	}
}
