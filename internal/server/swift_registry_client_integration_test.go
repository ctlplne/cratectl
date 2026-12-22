//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// swiftRegistryConfig is what swift package-registry login records for a
// token credential; stock login itself refuses a registry without HTTPS.
// SwiftPM keys the credential by host and port. A publication over HTTP must
// leave it out, because SwiftPM refuses --allow-insecure-http beside one.
func swiftRegistryConfig(t *testing.T, registry string, publishing bool) []byte {
	t.Helper()
	config := map[string]any{"version": 1, "registries": map[string]any{"[default]": map[string]any{"url": registry, "supportsAvailability": false}}}
	if !publishing {
		config["authentication"] = map[string]any{"127.0.0.1:38443": map[string]any{"type": "token"}}
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// swiftPublishHTTP publishes a package folder over the test server's HTTP.
// SwiftPM before 6.4 sends no credential there, so its own archive is then
// published with stock curl, as the registry protocol describes.
func swiftPublishHTTP(t *testing.T, run func(args ...string) (string, error), configFile, registry, token, dir, id, version, scratch string) (string, error) {
	t.Helper()
	if err := os.WriteFile(configFile, swiftRegistryConfig(t, registry, true), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := run("publish", id, version, "--url", registry, "--scratch-directory", scratch, "--allow-insecure-http")
	if err == nil || !strings.Contains(out, "missing or invalid authentication credentials") {
		return out, err
	}
	archive := filepath.Join(scratch, id+"-"+version+".zip")
	if _, err := os.Stat(archive); err != nil {
		return out, fmt.Errorf("SwiftPM left no source archive: %w", err)
	}
	scope, name, _ := strings.Cut(id, ".")
	header := filepath.Join(scratch, "publisher.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--disable", "--silent", "--show-error", "--fail-with-body", "--noproxy", "*", "--max-time", "30", "--request", "PUT",
		"--header", "@" + header, "--header", "Accept: application/vnd.swift.registry.v1+json", "--form", "source-archive=@" + archive + ";type=application/zip"}
	if metadata, err := os.ReadFile(filepath.Join(dir, "package-metadata.json")); err == nil {
		args = append(args, "--form-string", "metadata="+string(metadata))
	}
	raw, err := exec.CommandContext(t.Context(), "curl", append(args, strings.TrimSuffix(registry, "/")+"/"+scope+"/"+name+"/"+version)...).CombinedOutput()
	t.Log("published", id, version, "with curl; this SwiftPM sends no credential over HTTP")
	return string(raw), err
}

// swiftBuildAndRun builds the App product in dir with stock SwiftPM and runs
// the program. It does not use swift run: before starting the program,
// SwiftPM 6.1 closes a descriptor that macOS 27 guards, and is killed.
func swiftBuildAndRun(t *testing.T, run func(args ...string) (string, error), dir string, global []string) (string, error) {
	t.Helper()
	if out, err := run(append(append([]string{"build"}, global...), "--product", "App")...); err != nil {
		return out, err
	}
	out, err := exec.CommandContext(t.Context(), filepath.Join(dir, ".build", "debug", "App")).CombinedOutput()
	return string(out), err
}
