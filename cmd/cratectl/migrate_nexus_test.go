// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The importer refuses incomplete arguments, ambiguous mappings, plain HTTP
// to non-loopback sources, shared state directories and an unauthorized
// change to the source.
func TestMigrateNexusArguments(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(state, "password")
	os.WriteFile(password, []byte("secret"), 0600)
	base := []string{"--source", "http://127.0.0.1:8081", "--source-user", "admin", "--source-password-file", password, "--config", filepath.Join(state, "missing.json"), "--state", state}
	cases := map[string][]string{
		"no command":      {},
		"unknown":         append([]string{"teleport"}, base...),
		"no mapping":      append([]string{"plan"}, base...),
		"bad mapping":     append(append([]string{"plan"}, base...), "--map", "src"),
		"bad target":      append(append([]string{"plan"}, base...), "--map", "src=Bad Name"),
		"remote http":     append([]string{"plan", "--source", "http://nexus.example.test", "--source-user", "a", "--source-password-file", password, "--config", "c", "--state", state}, "--map", "a=b"),
		"credentials url": append([]string{"plan", "--source", "https://u:p@nexus.example.test", "--source-user", "a", "--source-password-file", password, "--config", "c", "--state", state}, "--map", "a=b"),
	}
	for name, args := range cases {
		if err := runMigrateNexus(args, io.Discard); err == nil {
			t.Fatal("accepted", name)
		}
	}
	shared := t.TempDir()
	os.Chmod(shared, 0755)
	args := []string{"plan", "--source", "http://127.0.0.1:8081", "--source-user", "admin", "--source-password-file", password, "--config", "c", "--state", shared, "--map", "a=b"}
	if err := runMigrateNexus(args, io.Discard); err == nil || !strings.Contains(err.Error(), "owner-private") {
		t.Fatal("accepted a shared state directory", err)
	}
}
