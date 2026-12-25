// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/upstream"
)

// A selection is a kind of event, a family or an ending, and names something
// that happens.
func TestNotificationSelections(t *testing.T) {
	for selection, kinds := range map[string][2][]string{
		"release.created":            {{"release.created"}, {"release.decided", "release.created.again"}},
		"release.*":                  {{"release.created", "release.distribution.opened"}, {"released.created", "release", "huggingface.release.created"}},
		"release.distribution.*":     {{"release.distribution.opened"}, {"release.created"}},
		"*.published":                {{"artifact.published", "npm.version.published"}, {"artifact.unpublished", "published", "artifact.published.twice"}},
		"*.distribution.withdrawn":   {{"release.distribution.withdrawn"}, {"distribution.withdrawn", "release.distribution.opened"}},
		"storage.sweep.succeeded":    {{"storage.sweep.succeeded"}, {"storage.sweep.pending"}},
		"proxy.retrieval.*":          {{"proxy.retrieval.failed"}, {"proxy.cache.expired"}},
		"identity.emergency_access":  {{"identity.emergency_access"}, {"identity.emergency-access"}},
		"scim.*":                     {{"scim.user.created", "scim.roles.updated"}, {"identity.issued"}},
		"hold.matter.operation.held": {{"hold.matter.operation.held"}, {"hold.matter.operation"}},
	} {
		if !validNotificationSelection(selection) {
			t.Error("refused", selection)
		}
		for _, kind := range kinds[0] {
			if !notificationSelects(selection, kind) {
				t.Error(selection, "does not select", kind)
			}
		}
		for _, kind := range kinds[1] {
			if notificationSelects(selection, kind) {
				t.Error(selection, "selects", kind)
			}
		}
	}
	for _, selection := range []string{"", "*", "*.*", ".*", "*.", "**", "release", "release.", "release*", "*published", "releases.*", "artifact.publish", "storage.sweep.", "storage.sweep.*.*", "job.*", "job.claimed", "notification.*", "*.*.published", "Release.*"} {
		if validNotificationSelection(selection) {
			t.Error("accepted", selection)
		}
	}
}

func TestNotificationEndpointValidation(t *testing.T) {
	good := NotificationEndpoint{Name: "security", Upstream: upstream.Config{URL: "https://hooks.example.com/cratectl", Networks: []string{"0.0.0.0/0"}, CredentialRef: "hook-token"}, Events: []string{"identity.emergency_access"}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	quarantine := good
	quarantine.Events = []string{"artifact.quarantined", "identity.emergency_access"}
	if err := quarantine.Validate(); err != nil {
		t.Fatal("quarantine notifications are routable", err)
	}
	loopback := good
	loopback.Upstream.URL, loopback.Upstream.Networks = "http://127.0.0.1:8080/hooks", []string{"127.0.0.1/32"}
	if err := loopback.Validate(); err != nil {
		t.Fatal("loopback HTTP endpoints serve local testing", err)
	}
	for name, change := range map[string]func(e *NotificationEndpoint){
		"name":          func(e *NotificationEndpoint) { e.Name = "Security!" },
		"no events":     func(e *NotificationEndpoint) { e.Events = nil },
		"unknown event": func(e *NotificationEndpoint) { e.Events = []string{"artifact.publish"} },
		"repeated event": func(e *NotificationEndpoint) {
			e.Events = []string{"identity.emergency_access", "identity.emergency_access"}
		},
		"plain http":  func(e *NotificationEndpoint) { e.Upstream.URL = "http://hooks.example.com/cratectl" },
		"no networks": func(e *NotificationEndpoint) { e.Upstream.Networks = nil },
		"query":       func(e *NotificationEndpoint) { e.Upstream.URL = "https://hooks.example.com/cratectl?token=x" },
		"user info":   func(e *NotificationEndpoint) { e.Upstream.URL = "https://user:pass@hooks.example.com/cratectl" },
		"repository":  func(e *NotificationEndpoint) { e.Repositories = []string{"Apps"} },
		"repeated repository": func(e *NotificationEndpoint) {
			e.Repositories = []string{"apps", "apps"}
		},
		"signed query":   func(e *NotificationEndpoint) { e.Upstream.AllowSignedQuery = true },
		"credential ref": func(e *NotificationEndpoint) { e.Upstream.CredentialRef = "../token" },
	} {
		e := good
		e.Upstream.Networks = append([]string(nil), good.Upstream.Networks...)
		e.Events = append([]string(nil), good.Events...)
		change(&e)
		if err := e.Validate(); err == nil {
			t.Fatal("accepted an endpoint with a bad", name)
		}
	}
}
