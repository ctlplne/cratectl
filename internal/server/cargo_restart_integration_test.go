//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// halfThenFail sends the first half of a body and then fails, so the client
// aborts the request with the connection mid-body.
type halfThenFail struct{ data []byte }

func (h *halfThenFail) Read(p []byte) (int, error) {
	if len(h.data) == 0 {
		return 0, errors.New("transfer interrupted")
	}
	n := copy(p, h.data)
	h.data = h.data[n:]
	return n, nil
}

// Stock cargo against a real cratectld process over HTTPS: a publication
// cut off midway publishes nothing; four concurrent cargo publish runs of
// one version with different sources have exactly one winner; and after the
// daemon is killed and restarted, stock cargo fetches both versions with the
// published crate bytes.
func TestCargoSurviveDaemonRestartInterruptedAndConcurrentPublish(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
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
	const tenant, repo = "cargo-process", "crates"
	f := newReclaimProcesses(t, tenant)
	serve := f.serveTLS("cratectld-cargo")
	if code, out := f.request("POST", "/api/v1/repositories", "cargo-process-repository", map[string]any{"name": repo, "format": "cargo", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Cargo repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "cargo-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	// Concurrent publications each take their own home.
	var homes atomic.Int64
	home := func(token string) []string {
		t.Helper()
		dir := filepath.Join(private, "cargo-home", strconv.FormatInt(homes.Add(1), 10))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		index, _ := json.Marshal("sparse+" + f.url() + "/cargo/" + repo + "/index/")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + private, "CARGO_HOME=" + dir, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token,
			"CARGO_HTTP_CAINFO=" + f.ca, "CARGO_TERM_COLOR=never", "NO_PROXY=*", "no_proxy=*"}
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
	crate := func(name, version, body string) string {
		dir := filepath.Join(private, "src", name+"-"+version+"-"+crypt.Digest([]byte(body))[:8])
		manifest := "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl restart fixture\"\n"
		if err := os.MkdirAll(filepath.Join(dir, "src"), 0o700); err != nil || os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte(body), 0o600) != nil {
			t.Fatal("crate source", err)
		}
		return dir
	}
	publish := func(dir string) (string, error) {
		return run(append(home(f.admin), "CARGO_TARGET_DIR="+filepath.Join(dir, "target")), dir, "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify")
	}
	packaged := func(dir, name, version string) []byte {
		t.Helper()
		found, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*", name+"-"+version+".crate"))
		if len(found) == 0 {
			found = []string{filepath.Join(dir, "target", "package", name+"-"+version+".crate")}
		}
		data, err := os.ReadFile(found[0])
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := crate("restart-words", "1.0.0", "pub const WORD: &str = \"one\";\n")
	if out, err := publish(first); err != nil {
		t.Fatal("cargo publish 1.0.0", err, out)
	}
	versions := func() []string {
		t.Helper()
		// Cargo sends its token as the whole Authorization value.
		request, _ := http.NewRequest("GET", f.url()+"/cargo/"+repo+"/index/re/st/restart-words", nil)
		request.Header.Set("Authorization", f.admin)
		response, err := f.client(15 * time.Second).Do(request)
		if err != nil {
			t.Fatal("index", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatal("index", response.StatusCode, string(raw))
		}
		out := []string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var entry struct{ Vers string }
			if json.Unmarshal([]byte(line), &entry) == nil {
				out = append(out, entry.Vers)
			}
		}
		return out
	}

	// A publication cut off midway publishes nothing.
	body := bytes.Repeat([]byte("cut off publication "), 512)
	request, _ := http.NewRequest("PUT", f.url()+"/cargo/"+repo+"/api/v1/crates/new", &halfThenFail{data: body[:len(body)/2]})
	request.ContentLength = int64(len(body))
	request.Header.Set("Authorization", f.admin)
	if response, err := f.client(15 * time.Second).Do(request); err == nil {
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	if got := versions(); strings.Join(got, ",") != "1.0.0" {
		t.Fatal("an interrupted publication changed the index", got)
	}

	// Four concurrent publications of 1.1.0: exactly one winner.
	dirs := []string{}
	for n := 0; n < 4; n++ {
		dirs = append(dirs, crate("restart-words", "1.1.0", "pub const WORD: &str = \"contender "+strconv.Itoa(n)+"\";\n"))
	}
	errs := make([]error, len(dirs))
	var group sync.WaitGroup
	for n, dir := range dirs {
		group.Add(1)
		go func() {
			defer group.Done()
			_, errs[n] = publish(dir)
		}()
	}
	group.Wait()
	winner, wins := -1, 0
	for n, err := range errs {
		if err == nil {
			winner, wins = n, wins+1
		}
	}
	if wins != 1 {
		t.Fatal("concurrent cargo publish outcomes", errs)
	}

	// The daemon restarts; stock cargo fetches both versions.
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serveTLS("cratectld-cargo-restarted")
	for _, v := range [][2]string{{"1.0.0", first}, {"1.1.0", dirs[winner]}} {
		app := crate("restart-app", "0.1.0", "// consumer\n")
		manifest := filepath.Join(app, "Cargo.toml")
		raw, _ := os.ReadFile(manifest)
		if err := os.WriteFile(manifest, append(raw, []byte("[dependencies]\nrestart-words = { version = \"="+v[0]+"\", registry = \"cratectl\" }\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		env := home(reader)
		if out, err := run(env, app, "fetch"); err != nil {
			t.Fatal("cargo fetch after restart", v[0], err, out)
		}
		cached, _ := filepath.Glob(filepath.Join(strings.TrimPrefix(env[2], "CARGO_HOME="), "registry", "cache", "*", "restart-words-"+v[0]+".crate"))
		if len(cached) != 1 {
			t.Fatal("fetched crate after restart", v[0], cached)
		}
		if got, err := os.ReadFile(cached[0]); err != nil || !bytes.Equal(got, packaged(v[1], "restart-words", v[0])) {
			t.Fatal("fetched crate bytes after restart", v[0], err)
		}
	}
}
