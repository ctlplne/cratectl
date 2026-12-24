//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func TestCondaRetirementRestoreAndCollectionWithStockMicromamba(t *testing.T) {
	const tenant, repo = "conda-lifecycle", "retained-conda"
	const name = "cratectl-kept"
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	checkMicromamba(t, client)
	f := newReclaimProcesses(t, tenant)
	dependency, data := condaModernFixture(t, "linux-64", "cratectl-data", "2.2.0", "h0_0", 0, "Shared data.\n")
	files := map[string][]byte{dependency: data}
	var old []string
	latest := map[string]string{filepath.Base(dependency): crypt.Digest(data)}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		for n, build := range []string{"h0_0", "h1_1"} {
			path, archive := condaModernFixture(t, "noarch", name, version, build, int64(n), version+" "+build+"\n", "cratectl-data >=2.2.0")
			files[path] = archive
			if version == "1.0.0" {
				old = append(old, path)
			} else if n == 1 {
				latest[filepath.Base(path)] = crypt.Digest(archive)
			}
		}
	}
	check := func(stage string, visible bool, reader string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		channel := f.url() + "/conda/" + repo
		root, env := loginMicromamba(t, ctx, client, reader, channel)
		run := func(command string, args ...string) ([]byte, error) {
			t.Helper()
			options := []string{"--no-rc", command, "--override-channels", "--channel", channel, "--platform", "linux-64", "--repodata-ttl", "0", "--json", "--ssl-verify", f.ca}
			cmd := exec.CommandContext(ctx, client, append(options, args...)...)
			cmd.Dir, cmd.Env = root, env
			return cmd.Output()
		}
		out, err := run("search", name)
		var search struct {
			Result struct {
				Status string
				Pkgs   []struct {
					File   string `json:"fn"`
					SHA256 string
				}
			}
		}
		if err != nil || len(out) > 1<<20 || json.Unmarshal(out, &search) != nil || search.Result.Status != "OK" {
			t.Fatal(stage, "micromamba search", err)
		}
		expected := map[string]string{}
		for path, b := range files {
			if path != dependency && (visible || !slices.Contains(old, path)) {
				expected[filepath.Base(path)] = crypt.Digest(b)
			}
		}
		for _, pkg := range search.Result.Pkgs {
			if digest, ok := expected[pkg.File]; !ok || pkg.SHA256 != digest {
				t.Fatal(stage, "unexpected build", pkg.File)
			}
			delete(expected, pkg.File)
		}
		if len(expected) != 0 {
			t.Fatal(stage, "builds missing", expected)
		}
		// A successful solve must fetch the newest build and its Linux dependency.
		// Never link an environment or run package installation scripts.
		if _, err := run("create", "--prefix", root+"/current", "--download-only", "--yes", name+"==2.0.0"); err != nil {
			t.Fatal(stage, "download latest", err)
		}
		checkCondaDownloads(t, root, latest)
		out, err = run("create", "--prefix", root+"/previous", "--dry-run", "--yes", name+"==1.0.0")
		var result struct {
			Success  *bool
			Problems []string `json:"solver_problems"`
		}
		if ctx.Err() != nil || json.Unmarshal(out, &result) != nil || result.Success == nil || *result.Success != visible || (err == nil) != visible || !visible && len(result.Problems) == 0 {
			t.Fatal(stage, "previous version solve", err, result.Problems)
		}
	}
	exerciseHostedLifecycle(f, tenant, "conda", repo, files, old, old, check)
}
