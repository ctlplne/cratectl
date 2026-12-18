// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"testing"

	"ctlplne.dev/cratectl/internal/upstream"
)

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
		"unknown event": func(e *NotificationEndpoint) { e.Events = []string{"artifact.published"} },
		"repeated event": func(e *NotificationEndpoint) {
			e.Events = []string{"identity.emergency_access", "identity.emergency_access"}
		},
		"plain http":     func(e *NotificationEndpoint) { e.Upstream.URL = "http://hooks.example.com/cratectl" },
		"no networks":    func(e *NotificationEndpoint) { e.Upstream.Networks = nil },
		"query":          func(e *NotificationEndpoint) { e.Upstream.URL = "https://hooks.example.com/cratectl?token=x" },
		"user info":      func(e *NotificationEndpoint) { e.Upstream.URL = "https://user:pass@hooks.example.com/cratectl" },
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
