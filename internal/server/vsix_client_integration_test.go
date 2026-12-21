//go:build integration && vsce

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/vsix"
)

// Package a snippet-only extension in a fresh directory. There are no
// scripts, modules, activation events or executable entry points.
func packageSnippets(t *testing.T, name, version string, dependencies ...string) ([]byte, []byte) {
	t.Helper()
	cli := os.Getenv("CRATECTL_VSCE")
	if !filepath.IsAbs(cli) {
		t.Fatal("CRATECTL_VSCE must name the absolute path of the stock vsce command")
	}
	root := t.TempDir()
	work := filepath.Join(root, "extension")
	if err := os.MkdirAll(filepath.Join(work, "snippets"), 0700); err != nil {
		t.Fatal(err)
	}
	packageJSON := map[string]any{"publisher": "cratectl", "name": name, "version": version, "description": "Private gallery fixture",
		"displayName": "Cratectl " + name, "license": "MIT", "engines": map[string]string{"vscode": "^1.75.0"},
		"categories": []string{"Snippets"}, "keywords": []string{"cratectl", "fixture"},
		"contributes": map[string]any{"snippets": []map[string]string{{"language": "plaintext", "path": "./snippets/plain.json"}}}}
	if len(dependencies) > 0 {
		packageJSON["extensionDependencies"] = dependencies
	}
	manifest, err := json.Marshal(packageJSON)
	if err != nil {
		t.Fatal(err)
	}
	snippets, err := json.Marshal(map[string]any{"Example": map[string]any{"prefix": name, "body": []string{name + " " + version}}})
	if err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string][]byte{"package.json": manifest, "README.md": []byte("# Inert snippets\n"), "snippets/plain.json": snippets} {
		if err := os.WriteFile(filepath.Join(work, path), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	out := filepath.Join(root, "plugin.vsix")
	cmd := exec.CommandContext(ctx, cli, "package", "--no-dependencies", "--allow-missing-repository", "--skip-license", "--out", out)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + root, "TMPDIR=" + root, "PATH=" + os.Getenv("PATH"), "NPM_CONFIG_IGNORE_SCRIPTS=true", "NPM_CONFIG_OFFLINE=true", "NO_UPDATE_NOTIFIER=1"}
	if err := cmd.Run(); err != nil {
		t.Fatal("vsce package", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b, manifest
}

func TestVSCEPackageDescriptor(t *testing.T) {
	raw, want := packageSnippets(t, "helpers", "1.2.0", "cratectl.base")
	p, manifest, err := vsix.Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), vsix.Coordinate{ID: "cratectl.helpers", Version: "1.2.0"})
	if err != nil || !bytes.Equal(manifest, want) || p.Engine != "^1.75.0" || len(p.Dependencies) != 1 || p.Dependencies[0] != "cratectl.base" {
		t.Fatal("stock VSIX inspection", err, p.ID)
	}
}
