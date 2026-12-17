//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock Conan creates and uploads a recipe and a dependent one with their
// packages to a source tenant; a replica in another tenant pulls every
// revision file, and stock Conan installs and deploys the graph from the
// replica. The replica refuses uploads, and a source denial of the
// dependency makes a fresh install fail.
func TestReplicationPullsConanPackagesWithStockConan(t *testing.T) {
	replicationConanPackagesJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsConanPackagesWithStockConan(t *testing.T) {
	replicationConanPackagesJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesConanPackagesWithStockConan(t *testing.T) {
	replicationConanPackagesJourney(t, true, false)
}

func replicationConanPackagesJourney(t *testing.T, push, installations bool) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "conan-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "recipes"
	p.replicaRepositories(repo, store.ConanFormat)
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	type conanClient struct{ home, token string }
	run := func(c conanClient, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + c.home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + c.token}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(c conanClient, dir string, args ...string) string {
		t.Helper()
		out, err := run(c, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	client := func(name, token string) conanClient {
		t.Helper()
		c := conanClient{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		base := p.base
		if token == p.replicaReader || token == p.replicaAdmin {
			base = p.rbase
		}
		must(c, private, "remote", "add", repo, base+"/conan/"+repo)
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
		return c
	}
	publisher, consumer, replicaAdmin := client("publisher", p.sourceOwner), client("consumer", p.replicaReader), client("replica-admin", p.replicaAdmin)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))
	recipes := filepath.Join(private, "recipes")
	write(filepath.Join(recipes, "words", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import copy
import os

class Words(ConanFile):
    name = "words"
    version = "1.0"
    exports_sources = "src/*"

    def package(self):
        copy(self, "*.txt", os.path.join(self.source_folder, "src"), os.path.join(self.package_folder, "share"))
`)
	write(filepath.Join(recipes, "words", "src", "words.txt"), "hello from a replica\n")
	write(filepath.Join(recipes, "greeter", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Greeter(ConanFile):
    name = "greeter"
    version = "1.0"
    requires = "words/1.0"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "greeting.txt"), "greetings\n")
`)
	must(publisher, recipes, "create", "words")
	must(publisher, recipes, "create", "greeter")
	must(publisher, private, "upload", "*", "-r", repo, "--confirm")
	if got := p.sync(repo); got["copied"] < 6 {
		t.Fatal("first pass", got)
	}
	deploys := 0
	install := func() (string, string, error) {
		deploys++
		folder := filepath.Join(private, "deploy", strings.Repeat("x", deploys))
		must(consumer, private, "remove", "*", "--confirm")
		out, err := run(consumer, private, "install", "--requires=greeter/1.0", "-r", repo, "--deployer=full_deploy", "--deployer-folder="+folder)
		return out, filepath.Join(folder, "full_deploy", "host"), err
	}
	out, root, err := install()
	if err != nil {
		t.Fatal("install from the replica", err, out)
	}
	if got := string(mustRead(t, filepath.Join(root, "words", "1.0", "share", "words.txt"))); got != "hello from a replica\n" {
		t.Fatal("deployed dependency from the replica", got)
	}
	if out, err := run(replicaAdmin, private, "upload", "words/1.0", "-r", repo, "--confirm", "--force"); err == nil {
		t.Fatal("upload to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	denied := 0
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "words") && digest != "" {
			p.deny(repo, path, digest)
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("source holds no words files", p.artifacts(repo))
	}
	if got := p.sync(repo); int(got["withdrawn"]) != denied {
		t.Fatal("denial pass", got, denied)
	}
	if out, _, err := install(); err == nil {
		t.Fatal("installed a graph whose dependency was withdrawn at the source", out)
	}
}
