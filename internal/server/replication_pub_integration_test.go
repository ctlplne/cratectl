//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock dart publishes a package and a dependent one to a source tenant; a
// replica in another tenant pulls them, and stock dart resolves and runs an
// application against the replica. The replica refuses publication, and a
// source denial of the dependency makes a fresh resolution fail.
func TestReplicationPullsPubPackagesWithStockDart(t *testing.T) {
	replicationPubPackagesJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsPubPackagesWithStockDart(t *testing.T) {
	replicationPubPackagesJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesPubPackagesWithStockDart(t *testing.T) {
	replicationPubPackagesJourney(t, true, false)
}

func replicationPubPackagesJourney(t *testing.T, push, installations bool) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "pub-replica", false, installations)
	defer done()
	p.pushMode = push
	const repo = "dartpkgs"
	p.replicaRepositories(repo, store.PubFormat)
	hosted, replicaHosted := p.base+"/pub/"+repo, p.rbase+"/pub/"+repo
	private := t.TempDir()
	caches := 0
	run := func(token, dir string, fresh bool, args ...string) (string, error) {
		t.Helper()
		cache := filepath.Join(private, "pub-cache")
		if fresh {
			caches++
			cache += "-" + strconv.Itoa(caches)
		}
		url := hosted
		if token == p.replicaReader || token == p.replicaAdmin {
			url = replicaHosted
		}
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + cache,
			"PUB_HOSTED_URL=" + url, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(token, dir string, args ...string) string {
		t.Helper()
		out, err := run(token, dir, false, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.TrimSpace(must(p.sourceOwner, private, "--version")))
	must(p.sourceOwner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	if replicaHosted != hosted {
		must(p.sourceOwner, private, "pub", "token", "add", replicaHosted, "--env-var", "CRATECTL_PUB_TOKEN")
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	pkg := func(name, dependencies, library string) string {
		dir := filepath.Join(private, "src", name)
		write(dir, map[string]string{
			"pubspec.yaml": "name: " + name + "\nversion: 1.0.0\ndescription: An owned cratectl package that proves pub replication across tenants.\n" +
				"repository: https://example.test/" + name + "\npublish_to: " + hosted + "\nenvironment:\n  sdk: ^3.0.0\n" + dependencies,
			"LICENSE":               "Owned test fixture; no rights are granted.\n",
			"README.md":             "# " + name + "\n\nAn owned cratectl replication package.\n",
			"CHANGELOG.md":          "## 1.0.0\n\n- Replication release.\n",
			"lib/" + name + ".dart": library,
		})
		return dir
	}
	words := pkg("words", "", "/// The salutation.\nString salutation() => 'Hello from a replica';\n")
	greeter := pkg("greeter", "dependencies:\n  words: ^1.0.0\n", "import 'package:words/words.dart';\n\n/// Greets.\nString greet() => salutation();\n")
	for _, dir := range []string{words, greeter} {
		if out := must(p.sourceOwner, dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("publish", dir, out)
		}
	}
	if got := p.sync(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet());\n",
	})
	resolve := func() (string, error) {
		_ = os.Remove(filepath.Join(app, "pubspec.lock"))
		return run(p.replicaReader, app, true, "pub", "get")
	}
	if out, err := resolve(); err != nil {
		t.Fatal("pub get from the replica", err, out)
	}
	if out, err := run(p.replicaReader, app, false, "run", "bin/app.dart"); err != nil || strings.TrimSpace(out) != "Hello from a replica" {
		t.Fatal("run against the replica", err, out)
	}
	replicaWords := filepath.Join(private, "replica-src", "words")
	write(replicaWords, map[string]string{"pubspec.yaml": strings.Replace(string(mustRead(t, filepath.Join(words, "pubspec.yaml"))), "publish_to: "+hosted, "publish_to: "+replicaHosted, 1),
		"LICENSE": "Owned test fixture; no rights are granted.\n", "README.md": "# words\n", "CHANGELOG.md": "## 1.0.0\n", "lib/words.dart": "String salutation() => 'Rejected';\n"})
	if out, err := run(p.replicaAdmin, replicaWords, true, "pub", "publish", "--force"); err == nil || strings.Contains(out, "Published") {
		t.Fatal("publish to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	denied := false
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "words") && strings.HasSuffix(path, ".tar.gz") {
			p.deny(repo, path, digest)
			denied = true
		}
	}
	if !denied {
		t.Fatal("source holds no words archive", p.artifacts(repo))
	}
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := resolve(); err == nil {
		t.Fatal("resolved a dependency withdrawn at the source", out)
	}
}
