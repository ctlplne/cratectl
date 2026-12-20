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
	"ctlplne.dev/cratectl/internal/upstream"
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

// A Conan proxy is a replication source of what it cached (ADR 0197). Stock
// Conan 2 uploads words, greeter, which requires words, and an unused recipe
// to an origin; a consumer installs greeter through a proxy of the origin,
// which caches its recipe and package files and words'; a replica in another
// tenant pulls the proxy's feed, and stock Conan installs and deploys greeter
// with words' exact files from it, while the recipe no client fetched never
// reaches it. A denial at the proxy withdraws words from the replica.
func TestReplicationPullsConanProxyPackagesWithStockConan(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "conan-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "conan-origin", "conan-mirror", "conan-edge"
	originURL := p.base + "/conan/" + origin
	p.s.UpstreamCredentials[p.source.Tenant+"/conan-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.source, store.Repository{Name: mirror, Format: store.ConanFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "conan-origin"},
			// A cratectl origin marks downloads no-store.
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.ConanFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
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
	client := func(name, token, remote string) conanClient {
		t.Helper()
		c := conanClient{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		must(c, private, "remote", "add", "cratectl", remote)
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
		return c
	}
	publisher := client("publisher", p.sourceOwner, originURL)
	prober := client("prober", p.sourceOwner, p.base+"/conan/"+mirror)
	consumer := client("consumer", p.replicaReader, p.rbase+"/conan/"+edge)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))
	recipes := filepath.Join(private, "recipes")
	recipe := func(name, requires, body string) {
		requirement := ""
		if requires != "" {
			requirement = "    requires = \"" + requires + "\"\n"
		}
		write(filepath.Join(recipes, name, "conanfile.py"), "from conan import ConanFile\nfrom conan.tools.files import save\nimport os\n\nclass Recipe(ConanFile):\n    name = \""+name+"\"\n    version = \"1.0\"\n"+requirement+
			"\n    def package(self):\n        save(self, os.path.join(self.package_folder, \"share\", \""+name+".txt\"), \""+body+"\\n\")\n")
	}
	recipe("words", "", "hello through a proxy replica")
	recipe("greeter", "words/1.0", "greetings")
	recipe("unused", "", "never fetched")
	for _, name := range []string{"words", "greeter", "unused"} {
		must(publisher, recipes, "create", name)
	}
	must(publisher, private, "upload", "*", "-r", "cratectl", "--confirm")
	deploys := 0
	install := func(c conanClient, reference string) (string, string, error) {
		deploys++
		folder := filepath.Join(private, "deploy", strings.Repeat("x", deploys))
		must(c, private, "remove", "*", "--confirm")
		out, err := run(c, private, "install", "--requires="+reference, "-r", "cratectl", "--deployer=full_deploy", "--deployer-folder="+folder)
		return out, filepath.Join(folder, "full_deploy", "host"), err
	}
	// Stock Conan fills the proxy's cache with greeter and words only.
	if out, _, err := install(prober, "greeter/1.0"); err != nil {
		t.Fatal("install through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] < 6 {
		t.Fatal("first pass copies greeter's and words' cached files", got)
	}
	out, root, err := install(consumer, "greeter/1.0")
	if err != nil {
		t.Fatal("install from the replica", err, out)
	}
	if got := string(mustRead(t, filepath.Join(root, "words", "1.0", "share", "words.txt"))); got != "hello through a proxy replica\n" {
		t.Fatal("deployed dependency from the replica", got)
	}
	if out, _, err := install(consumer, "unused/1.0"); err == nil {
		t.Fatal("a recipe no client fetched through the proxy reached the replica", out)
	}
	// A denial at the proxy withdraws words from the replica.
	denied := 0
	for path, digest := range p.artifacts(mirror) {
		if strings.HasPrefix(path, "conan/words/") {
			p.deny(mirror, path, digest)
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("the proxy's feed lacks the cached words files", p.artifacts(mirror))
	}
	if got := p.replicate(edge); int(got["withdrawn"]) != denied {
		t.Fatal("denial pass", got, denied)
	}
	if out, _, err := install(consumer, "greeter/1.0"); err == nil {
		t.Fatal("installed a graph whose dependency was denied at the proxy from the replica", out)
	}
}
