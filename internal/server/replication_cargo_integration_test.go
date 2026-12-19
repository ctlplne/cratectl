//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock cargo publishes a crate and a dependent one over HTTPS to a source
// tenant's sparse registry; a replica in another tenant pulls them over
// HTTPS, trusting the source's private CA, and stock cargo fetches the
// dependent project's graph from the replica with the source's exact crate
// bytes. The replica refuses publication, and a source denial of the
// dependency makes a fresh fetch fail.
func TestReplicationPullsCargoCratesWithStockCargo(t *testing.T) { replicationCargoJourney(t, false) }

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsCargoCratesWithStockCargo(t *testing.T) {
	replicationCargoJourney(t, true)
}

func replicationCargoJourney(t *testing.T, installations bool) {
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
	p, done := newReplicationPairOn(t, "cargo-replica", true, installations)
	defer done()
	const repo = "crates"
	p.repositories(repo, "cargo")
	private := t.TempDir()
	homes := 0
	home := func(token string) []string {
		t.Helper()
		homes++
		dir := filepath.Join(private, "cargo-home", strconv.Itoa(homes))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		base := p.base
		if token == p.replicaReader || token == p.replicaAdmin {
			base = p.rbase
		}
		index, _ := json.Marshal("sparse+" + base + "/cargo/" + repo + "/index/")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + private, "CARGO_HOME=" + dir, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token,
			"CARGO_HTTP_CAINFO=" + p.caFile, "CARGO_TERM_COLOR=never", "NO_PROXY=*", "no_proxy=*"}
		// The runner's cargo is rustup's proxy, which finds its toolchains
		// under the original home rather than this private one.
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
		manifest := "[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl replication fixture\"\n" + dependency
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0600); err != nil || os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte("// Inert replication fixture.\n"), 0600) != nil {
			t.Fatal("crate source", err)
		}
		return dir
	}
	publisher := home(p.sourceOwner)
	crates := map[string][]byte{}
	for _, c := range [][2]string{{"replicated-words", ""}, {"replicated-greeter", "[dependencies]\nreplicated-words = { version = \"1.0.0\", registry = \"cratectl\" }\n"}} {
		dir := project(c[0], c[1])
		if out, err := run(append(publisher, "CARGO_TARGET_DIR="+filepath.Join(dir, "target")), dir, "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify"); err != nil {
			t.Fatal("cargo publish", c[0], err, out)
		}
		packaged, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*", c[0]+"-1.0.0.crate"))
		if direct := filepath.Join(dir, "target", "package", c[0]+"-1.0.0.crate"); len(packaged) == 0 {
			packaged = []string{direct}
		}
		crates[c[0]] = mustRead(t, packaged[0])
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	app := project("app", "[dependencies]\nreplicated-greeter = { version = \"1.0.0\", registry = \"cratectl\" }\n")
	fetch := func() (string, string, error) {
		env := home(p.replicaReader)
		_ = os.Remove(filepath.Join(app, "Cargo.lock"))
		out, err := run(env, app, "fetch")
		return strings.TrimPrefix(env[2], "CARGO_HOME="), out, err
	}
	cargoHome, out, err := fetch()
	if err != nil {
		t.Fatal("cargo fetch from the replica", err, out)
	}
	for name, raw := range crates {
		matches, _ := filepath.Glob(filepath.Join(cargoHome, "registry", "cache", "*", name+"-1.0.0.crate"))
		if len(matches) != 1 || !bytes.Equal(mustRead(t, matches[0]), raw) {
			t.Fatal("fetched crate differs from the published one", name, matches)
		}
	}
	if out, err := run(append(home(p.replicaAdmin), "CARGO_TARGET_DIR="+filepath.Join(private, "target-replica")), filepath.Join(private, "src", "replicated-words"),
		"publish", "--registry", "cratectl", "--allow-dirty", "--no-verify"); err == nil {
		t.Fatal("publish to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	words := ""
	for path, digest := range p.artifacts(repo) {
		if digest == crypt.Digest(crates["replicated-words"]) {
			p.deny(repo, path, digest)
			words = path
		}
	}
	if words == "" {
		t.Fatal("source holds no words crate", p.artifacts(repo))
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := fetch(); err == nil {
		t.Fatal("fetched a dependency withdrawn at the source", out)
	}
}

// The Cargo template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, a writer publishes a
// crate with the template's config.toml and cargo publish line, the token
// in the variable the template names, and a reader's project that depends
// on it through registry "cratectl" fetches it with a reader's token. The
// template's [http] cainfo is what lets cargo trust the operator's CA:
// without it the same fetch is refused before any request reaches the
// server.
func TestClientConfigurationCargoTemplateWorksWithStockCargo(t *testing.T) {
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
	p, done := newReplicationPairWith(t, "cargo-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "cargo-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "cargo", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	config, rest, ok := strings.Cut(strings.TrimPrefix(template, "# Cargo config.toml\n"), "\n\n# Supply CARGO_REGISTRIES_CRATECTL_TOKEN")
	lines := strings.Split(strings.TrimSpace(rest), "\n")
	if !ok || !strings.Contains(config, "[http]\ncainfo = \"/private/path/ca.crt\"") || lines[len(lines)-1] != "cargo publish --registry cratectl" {
		t.Fatal("the Cargo template changed shape", template)
	}
	config = strings.ReplaceAll(config, "/private/path/ca.crt", p.caFile) + "\n"
	untrusted, _, _ := strings.Cut(config, "\n[http]")
	private := t.TempDir()
	homes := 0
	run := func(token, config, dir, script string) (string, string, error) {
		t.Helper()
		homes++
		home := filepath.Join(private, "cargo-home", strconv.Itoa(homes))
		if err := os.MkdirAll(home, 0o700); err != nil || os.WriteFile(filepath.Join(home, "config.toml"), []byte(config), 0o600) != nil {
			t.Fatal("cargo home", err)
		}
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + private, "CARGO_HOME=" + home, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token,
			"CARGO_TARGET_DIR=" + filepath.Join(private, "target", strconv.Itoa(homes)), "CARGO_TERM_COLOR=never", "NO_PROXY=*", "no_proxy=*"}
		if rustup != "" {
			cmd.Env = append(cmd.Env, "RUSTUP_HOME="+rustup)
		}
		err := cmd.Run()
		return home, out.String(), err
	}
	project := func(name, dependency string) string {
		t.Helper()
		dir := filepath.Join(private, "src", name)
		manifest := "[package]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl template fixture\"\n" + dependency
		if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil || os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte("//! Inert template fixture.\n"), 0o600) != nil {
			t.Fatal("crate source", err)
		}
		return dir
	}
	words := project("template-words", "")
	if _, out, err := run(p.sourceOwner, config, words, lines[len(lines)-1]); err != nil {
		t.Fatal("cargo publish through the template", err, out)
	}
	app := project("template-app", "[dependencies]\ntemplate-words = { version = \"1.0.0\", registry = \"cratectl\" }\n")
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/cargo/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, _, err = run(reader, untrusted, app, "cargo fetch")
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("cargo sent a request to a server it could not verify", err, reached.Load())
	}
	home, out, err := run(reader, config, app, "cargo fetch")
	if err != nil {
		t.Fatal("cargo fetch through the template", err, out)
	}
	if matches, _ := filepath.Glob(filepath.Join(home, "registry", "cache", "*", "template-words-1.0.0.crate")); len(matches) != 1 {
		t.Fatal("cargo did not fetch the published crate", matches)
	}
}
