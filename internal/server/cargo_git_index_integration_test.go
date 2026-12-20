//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Stock cargo uses a hosted Cargo repository through its legacy git index
// (ADR 0219), the registry form whose index URL has no sparse+ prefix: it
// publishes a crate and a dependent one, waiting for each to appear in the
// git index it fetches, then fetches an application's dependencies through
// the index with the exact published bytes. A denied version leaves the git
// index, so a fresh fetch fails, and another tenant's credential fetches no
// index.
func TestCargoGitIndexWithStockCargo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// The project's pinned cargo locally; the runner's stock cargo on CI.
	toolchain := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin")
	cargo := filepath.Join(toolchain, "cargo")
	if _, err := os.Stat(cargo); err != nil {
		if cargo, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
		toolchain = filepath.Dir(cargo)
	}
	rustup := os.Getenv("RUSTUP_HOME")
	if home, err := os.UserHomeDir(); rustup == "" && err == nil {
		rustup = filepath.Join(home, ".rustup")
	}
	if _, err := os.Stat(rustup); err != nil {
		rustup = ""
	}
	// Authenticated Cargo needs the registry's HTTPS address.
	p, done := newReplicationPairOn(t, "cargo-git-other", true, false)
	defer done()
	const repo = "crates-git"
	p.repositories(repo, "cargo")
	private := t.TempDir()
	homes := 0
	// home makes a cargo home whose registry is the git index, with the
	// token for cargo and, for git, a credential helper giving it as the
	// password.
	home := func(token string) []string {
		t.Helper()
		homes++
		dir := filepath.Join(private, "cargo-home", strconv.Itoa(homes))
		user := filepath.Join(private, "user", strconv.Itoa(homes))
		if err := os.MkdirAll(dir, 0700); err != nil || os.MkdirAll(user, 0700) != nil {
			t.Fatal(err)
		}
		index, _ := json.Marshal(p.base + "/cargo/" + repo + "/index.git")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(user, ".gitconfig"), []byte("[credential]\n\thelper = \"!f() { test \\\"$1\\\" = get && echo username=cargo && echo password="+token+"; }; f\"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + user, "CARGO_HOME=" + dir, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token,
			"CARGO_HTTP_CAINFO=" + p.caFile, "CARGO_TERM_COLOR=never", "NO_PROXY=*", "no_proxy=*", "GIT_TERMINAL_PROMPT=0",
			// The system git configuration may name a keychain credential
			// helper that waits for a desktop prompt.
			"GIT_CONFIG_NOSYSTEM=1",
			// With a private CA cargo fetches git through its curl transport,
			// which answers no authentication challenge; Cargo documents
			// git-fetch-with-cli for authenticated git registries.
			"CARGO_NET_GIT_FETCH_WITH_CLI=true", "GIT_SSL_CAINFO=" + p.caFile}
		if rustup != "" {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		return env
	}
	run := func(env []string, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cargo, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run(home(""), private, "--version")
	t.Logf("stock %s", strings.TrimSpace(version))
	project := func(name, dependency string) string {
		dir := filepath.Join(private, "src", name)
		if err := os.MkdirAll(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		manifest := "[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl git index fixture\"\n" + dependency
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0600); err != nil || os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte("// Inert git index fixture.\n"), 0600) != nil {
			t.Fatal("crate source", err)
		}
		return dir
	}
	publisher := home(p.sourceOwner)
	crates := map[string][]byte{}
	for _, c := range [][2]string{{"git-words", ""}, {"git-greeter", "[dependencies]\ngit-words = { version = \"1.0.0\", registry = \"cratectl\" }\n"}} {
		dir := project(c[0], c[1])
		if out, err := run(append(publisher, "CARGO_TARGET_DIR="+filepath.Join(dir, "target")), dir, "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify"); err != nil {
			t.Fatal("cargo publish through the git index", c[0], err, out)
		}
		packaged, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*", c[0]+"-1.0.0.crate"))
		if direct := filepath.Join(dir, "target", "package", c[0]+"-1.0.0.crate"); len(packaged) == 0 {
			packaged = []string{direct}
		}
		crates[c[0]] = mustRead(t, packaged[0])
	}
	reader := provisionReader(t, p, "cargo-git-reader")
	app := project("app", "[dependencies]\ngit-greeter = { version = \"1.0.0\", registry = \"cratectl\" }\n")
	fetch := func(token string) (string, string, error) {
		env := home(token)
		_ = os.Remove(filepath.Join(app, "Cargo.lock"))
		out, err := run(env, app, "fetch")
		return strings.TrimPrefix(env[2], "CARGO_HOME="), out, err
	}
	cargoHome, out, err := fetch(reader)
	if err != nil {
		t.Fatal("cargo fetch through the git index", err, out)
	}
	for name, raw := range crates {
		matches, _ := filepath.Glob(filepath.Join(cargoHome, "registry", "cache", "*", name+"-1.0.0.crate"))
		if len(matches) != 1 || !bytes.Equal(mustRead(t, matches[0]), raw) {
			t.Fatal("fetched crate differs from the published one", name, matches)
		}
	}
	if indexes, _ := filepath.Glob(filepath.Join(cargoHome, "registry", "index", "*", ".git")); len(indexes) != 1 {
		t.Fatal("cargo did not keep a git index", indexes)
	}

	// Another tenant's credential fetches no index.
	if _, out, err := fetch(p.replicaReader); err == nil {
		t.Fatal("another tenant fetched this tenant's git index", out)
	}

	// A denied version leaves the git index.
	words := ""
	for path, digest := range p.artifacts(repo) {
		if digest == crypt.Digest(crates["git-words"]) {
			p.deny(repo, path, digest)
			words = path
		}
	}
	if words == "" {
		t.Fatal("the repository holds no words crate", p.artifacts(repo))
	}
	if _, out, err := fetch(reader); err == nil || !strings.Contains(out, "git-words") {
		t.Fatal("fetched through the git index a dependency that was denied", err, out)
	}
}
