//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
)

// Stock conan search and list cover a hosted repository with more recipe
// files than one native listing allows: search pages through recipe files
// in path order, leaving package files out, and still lists only complete
// revisions.
func TestConanSearchPagesBeyondTheNativeLimit(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	const repo = "cpp"
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	// Six recipes have at least three recipe files each, more than eight.
	s.NativeVersionLimit = 8
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	private := t.TempDir()
	home := filepath.Join(private, "home")
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, []byte(body), 0o600) != nil {
			t.Fatal("write", path, err)
		}
	}
	write(filepath.Join(home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
	write(filepath.Join(home, "global.conf"), "core:non_interactive=True\n")
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + owner}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := run(dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	must(private, "remote", "add", repo, server.URL+"/conan/"+repo)
	if out, err := run(private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
		t.Fatal("remove default remote", err, out)
	}
	names := []string{}
	for n := 0; n < 6; n++ {
		name := "paged" + strconv.Itoa(n)
		names = append(names, name+"/1.0")
		dir := filepath.Join(private, "recipes", name)
		write(filepath.Join(dir, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Paged(ConanFile):
    name = "`+name+`"
    version = "1.0"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "paged.txt"), "`+name+`\n")
`)
		must(dir, "create", ".")
	}
	must(private, "upload", "*", "-r", repo, "--confirm")
	for _, args := range [][]string{{"search", "paged*", "-r", repo}, {"list", "paged*", "-r", repo}} {
		out := must(private, args...)
		for _, name := range names {
			if !strings.Contains(out, name) {
				t.Fatal("conan", args[0], "missed", name, out)
			}
		}
	}
}
