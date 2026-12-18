//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
)

// TestConanConcurrentUploadsOfOneRevisionWithStockClient uploads one recipe
// and package revision from two stock Conan 2 clients holding the same
// archives at once, each forcing every file, in three rounds: every upload
// succeeds, because publishing identical immutable files is idempotent, and
// the repository holds exactly that recipe revision with one package
// revision. A third client that packed the same revision into other archive
// bytes cannot replace the stored files (409); without --force its upload
// skips the revision the server already holds. A consumer installs the
// first archives' payload.
func TestConanConcurrentUploadsOfOneRevisionWithStockClient(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	s, _, owner, admin := schemaServer(t)
	const repo = "conan-race"
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	run := func(home, dir string, args ...string) (string, error) {
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NO_COLOR=1",
			"CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + owner}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(home, dir string, args ...string) string {
		t.Helper()
		out, err := run(home, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	home := func(name string) string {
		t.Helper()
		h := filepath.Join(private, name)
		write(filepath.Join(h, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(h, "global.conf"), "core:non_interactive=True\n")
		must(h, private, "remote", "add", repo, server.URL+"/conan/"+repo)
		if out, err := run(h, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
		return h
	}
	first := home("first")
	t.Log("stock", strings.TrimSpace(must(first, private, "--version")))
	recipe := filepath.Join(private, "recipe")
	write(filepath.Join(recipe, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Race(ConanFile):
    name = "race"
    version = "1.0"
    exports_sources = "payload.txt"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "race.txt"), "raced payload\n")
`)
	write(filepath.Join(recipe, "payload.txt"), "sources\n")
	must(first, recipe, "create", ".")
	// Conan packs the archives at the first upload and keeps them; a copy of
	// the home afterwards holds byte-identical archives of the same revisions.
	must(first, private, "upload", "race/1.0", "-r", repo, "-c")
	second := filepath.Join(private, "second")
	if out, err := exec.Command("/bin/cp", "-R", first, second).CombinedOutput(); err != nil {
		t.Fatal("copy the Conan home", err, string(out))
	}
	for round := 1; round <= 3; round++ {
		var wait sync.WaitGroup
		outputs, failures := make([]string, 2), make([]error, 2)
		for n, h := range []string{first, second} {
			wait.Add(1)
			go func() {
				defer wait.Done()
				outputs[n], failures[n] = run(h, private, "upload", "race/1.0", "-r", repo, "-c", "--force")
			}()
		}
		wait.Wait()
		for n := range outputs {
			if failures[n] != nil {
				t.Fatal("concurrent upload", round, n, failures[n], outputs[n])
			}
		}
	}
	list := func(path string, into any) {
		t.Helper()
		w := nugetHTTP(t, s, owner, http.MethodGet, "/conan/"+repo+"/v2/conans/race/1.0/_/_/"+path, nil, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatal("list", path, w.Code, w.Body.String())
		}
	}
	var recipes struct {
		Revisions []struct {
			Revision string `json:"revision"`
		} `json:"revisions"`
	}
	list("revisions", &recipes)
	if len(recipes.Revisions) != 1 {
		t.Fatal("recipe revisions after concurrent uploads", recipes.Revisions)
	}
	rrev := recipes.Revisions[0].Revision
	var packages map[string]any
	searched := nugetHTTP(t, s, owner, http.MethodGet, "/conan/"+repo+"/v2/conans/race/1.0/_/_/revisions/"+rrev+"/search", nil, "")
	if searched.Code != 200 || json.Unmarshal(searched.Body.Bytes(), &packages) != nil || len(packages) != 1 {
		t.Fatal("packages of the revision", searched.Code, searched.Body.String())
	}
	packageID := ""
	for id := range packages {
		packageID = id
		var revisions struct {
			Revisions []struct {
				Revision string `json:"revision"`
			} `json:"revisions"`
		}
		list("revisions/"+rrev+"/packages/"+id+"/revisions", &revisions)
		if len(revisions.Revisions) != 1 {
			t.Fatal("package revisions after concurrent uploads", revisions.Revisions)
		}
	}
	// Another client packs the same revisions into other archive bytes: the
	// stored files never change, and a normal upload finds them on the server.
	third := home("third")
	must(third, recipe, "create", ".")
	if out, err := run(third, private, "upload", "race/1.0", "-r", repo, "-c", "--force"); err == nil || !strings.Contains(out, "409") {
		t.Fatal("other archive bytes replaced a stored revision file", err, out)
	}
	if out := must(third, private, "upload", "race/1.0", "-r", repo, "-c"); !strings.Contains(out, "Skipped") && !strings.Contains(out, "already in server") {
		t.Fatal("an upload without --force did not skip the stored revision", out)
	}
	consumer := home("consumer")
	must(consumer, private, "install", "--requires=race/1.0", "-r", repo)
	folder := strings.TrimSpace(must(consumer, private, "cache", "path", "race/1.0:"+packageID))
	if data, err := os.ReadFile(filepath.Join(folder, "share", "race.txt")); err != nil || string(data) != "raced payload\n" {
		t.Fatal("installed package", folder, err, string(data))
	}
}
