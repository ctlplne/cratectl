//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// bazelModuleArchive builds a gzip tar with one top-level directory.
func bazelModuleArchive(t *testing.T, prefix string, files map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for name, body := range files {
		if err := archive.WriteHeader(&tar.Header{Name: prefix + "/" + name, Mode: 0o644, Size: int64(len(body)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil || compressed.Close() != nil {
		t.Fatal("archive", err)
	}
	return buffer.Bytes()
}

// Stock curl publishes a module's source archive to a hosted Bazel registry;
// stock Bazel resolves the module from the registry, downloads and checks
// the archive, and builds a target that uses its file. Mismatched archives,
// republication and reader uploads are refused, anonymous reads are refused,
// and a denial of the archive removes the version so a fresh build fails.
func TestBazelRegistryWithStockBazel(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// Stock bazelisk on PATH, the CI bootstrap's pinned copy, or stock bazel.
	bazel, err := exec.LookPath("bazelisk")
	if err != nil {
		if _, statErr := os.Stat(filepath.Join(root, ".cache/bin/bazelisk")); statErr == nil {
			bazel, err = filepath.Join(root, ".cache/bin/bazelisk"), nil
		} else if bazel, err = exec.LookPath("bazel"); err != nil {
			t.Fatal("stock bazel or bazelisk is required; integration never silently skips", err)
		}
	}
	p, done := newReplicationPair(t, "bazel-other")
	defer done()
	ctx := context.Background()
	const repo = "bzl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.BazelFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "bazel-reader")
	private := t.TempDir()
	registry := p.base + "/bazel/" + repo + "/"
	request := func(token, method, path string, body []byte) string {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--request", method}
		if token != "" {
			header := filepath.Join(private, token[:8]+".header")
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		if body != nil {
			file := filepath.Join(private, "upload.tar.gz")
			if err := os.WriteFile(file, body, 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, registry+path)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		return out.String()
	}
	greet := bazelModuleArchive(t, "greet-1.0.0", map[string]string{
		"MODULE.bazel": "# An owned fixture module.\nmodule(\n    name = \"greet\",\n    version = \"1.0.0\",\n)\n",
		"BUILD.bazel":  "exports_files([\"greeting.txt\"])\n",
		"greeting.txt": "Hello from a cratectl Bazel registry\n",
	})
	archivePath := "archives/greet/1.0.0/greet-1.0.0.tar.gz"
	if code := request(p.sourceOwner, "PUT", archivePath, greet); code != "201" {
		t.Fatal("publish", code)
	}
	if code := request(p.sourceOwner, "PUT", archivePath, greet); code != "409" {
		t.Fatal("republish", code)
	}
	mismatched := bazelModuleArchive(t, "greet-2.0.0", map[string]string{"MODULE.bazel": "module(name = \"other\", version = \"2.0.0\")\n"})
	if code := request(p.sourceOwner, "PUT", "archives/greet/2.0.0/greet-2.0.0.tar.gz", mismatched); code != "400" {
		t.Fatal("mismatched module accepted", code)
	}
	if code := request(reader, "PUT", "archives/greet/3.0.0/greet-3.0.0.tar.gz", greet); code != "403" {
		t.Fatal("reader publish", code)
	}
	if code := request("", "GET", "modules/greet/metadata.json", nil); code != "401" {
		t.Fatal("anonymous registry read", code)
	}

	// Stock Bazel builds against the registry with a credential helper.
	tokenFile := filepath.Join(private, "reader.token")
	helper := filepath.Join(private, "credential-helper")
	if err := os.WriteFile(tokenFile, []byte(reader), 0600); err != nil || os.WriteFile(helper, []byte("#!/bin/sh\ncat >/dev/null\nprintf '{\"headers\":{\"Authorization\":[\"Bearer %s\"]}}' \"$(cat '"+tokenFile+"')\"\n"), 0700) != nil {
		t.Fatal("credential helper", err)
	}
	// An empty repository cache makes Bazel fetch the archive from cratectl.
	cache := filepath.Join(private, "repository-cache")
	builds := 0
	build := func(extra ...string) (string, error) {
		builds++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(builds))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"MODULE.bazel": "module(name = \"consumer\")\nbazel_dep(name = \"greet\", version = \"1.0.0\")\n",
			"BUILD.bazel":  "genrule(name = \"out\", srcs = [\"@greet//:greeting.txt\"], outs = [\"out.txt\"], cmd = \"cp $< $@\")\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		outputRoot := filepath.Join(private, "bazel-out-"+strconv.Itoa(builds))
		var out bytes.Buffer
		args := append([]string{"--batch", "--output_user_root=" + outputRoot, "build", "//:out", "--lockfile_mode=off", "--registry=" + registry,
			"--registry=https://bcr.bazel.build/", "--repository_cache=" + cache, "--credential_helper=127.0.0.1=" + helper}, extra...)
		cmd := exec.Command(bazel, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(bazel) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private,
			"BAZELISK_HOME=" + filepath.Join(root, ".cache/cratectl-bazelisk"), "USE_BAZEL_VERSION=9.3.3"}
		err := cmd.Run()
		var result []byte
		if err == nil {
			result, err = os.ReadFile(filepath.Join(dir, "bazel-bin", "out.txt"))
		}
		// Bazel's output tree is read-only; let TempDir remove it.
		_ = exec.Command("chmod", "-R", "u+w", outputRoot).Run()
		if err != nil {
			return out.String(), err
		}
		return string(result), nil
	}
	if got, err := build(); err != nil || got != "Hello from a cratectl Bazel registry\n" {
		t.Fatal("bazel build against the registry", err, got)
	}

	// Yanking: the bazel.yanked property on the archive lists the version
	// under yanked_versions; stock bazel refuses it unless the build allows
	// it, and lifting the yank restores ordinary builds.
	yank := func(properties map[string]string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"path": archivePath, "properties": properties})
		w := httptest.NewRequest("PUT", "/api/v1/repositories/"+repo+"/properties", bytes.NewReader(body))
		w.Header.Set("Authorization", "Bearer "+p.sourceOwner)
		w.Header.Set("Content-Type", "application/json")
		w.Header.Set("Idempotency-Key", "bazel-yank-"+strconv.Itoa(len(properties)))
		rec := httptest.NewRecorder()
		p.s.ServeHTTP(rec, w)
		if rec.Code != 200 {
			t.Fatal("set the yank property", rec.Code, rec.Body.String())
		}
	}
	yank(map[string]string{store.BazelYankKey: "Known bad greeting"})
	var metadata struct {
		Yanked map[string]string `json:"yanked_versions"`
	}
	if raw := httptest.NewRecorder(); true {
		r := httptest.NewRequest("GET", "/bazel/"+repo+"/modules/greet/metadata.json", nil)
		r.Header.Set("Authorization", "Bearer "+reader)
		p.s.ServeHTTP(raw, r)
		if raw.Code != 200 || json.Unmarshal(raw.Body.Bytes(), &metadata) != nil || metadata.Yanked["1.0.0"] != "Known bad greeting" {
			t.Fatal("yanked metadata", raw.Code, raw.Body.String())
		}
	}
	if got, err := build(); err == nil || !strings.Contains(strings.ToLower(got), "yanked") {
		t.Fatal("bazel built a yanked version", err, got)
	}
	if got, err := build("--allow_yanked_versions=greet@1.0.0"); err != nil || got != "Hello from a cratectl Bazel registry\n" {
		t.Fatal("bazel build allowing the yanked version", err, got)
	}
	yank(map[string]string{})
	if got, err := build(); err != nil || got != "Hello from a cratectl Bazel registry\n" {
		t.Fatal("bazel build after the yank was lifted", err, got)
	}

	// A denial of the archive removes the version from the registry.
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, repo, archivePath, crypt.Digest(greet), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code := request(reader, "GET", "modules/greet/1.0.0/source.json", nil); code == "200" {
		t.Fatal("source.json served for a denied archive", code)
	}
	if got, err := build(); err == nil || !strings.Contains(got, "greet") {
		t.Fatal("built against a denied module, or failed for another reason", err, got)
	}
	if !strings.HasPrefix(registry, "http://127.0.0.1:") {
		t.Fatal("the credential helper scope does not match the registry", registry)
	}
}
