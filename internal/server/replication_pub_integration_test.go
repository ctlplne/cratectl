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
	"ctlplne.dev/cratectl/internal/upstream"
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

// A Pub proxy's cached archives replicate to a hosted replica (ADR 0197).
// Stock dart resolves an app through a source-tenant proxy of a hosted
// origin, which caches the archives it fetched at digest-pinned paths; a
// replica in another tenant pulls the proxy's feed, which names them at their
// hosted paths, and stock dart resolves and runs the app from the replica. A
// package no client fetched through the proxy is not replicated, and a denial
// at the proxy withdraws an archive from the replica.
func TestReplicationPullsPubProxyPackagesWithStockDart(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "pub-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "pub-origin", "pub-mirror", "pub-edge"
	originURL, mirrorURL, edgeURL := p.base+"/pub/"+origin, p.base+"/pub/"+mirror, p.rbase+"/pub/"+edge
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	p.s.UpstreamCredentials[p.source.Tenant+"/pub-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL + "/"}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: mirror, Format: store.PubFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL + "/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "pub-origin"},
			// A cratectl origin marks downloads no-store.
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.PubFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	private := t.TempDir()
	caches := 0
	run := func(hosted, token, dir string, args ...string) (string, error) {
		t.Helper()
		caches++
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache-"+strconv.Itoa(caches)),
			"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(hosted, token, dir string, args ...string) string {
		t.Helper()
		out, err := run(hosted, token, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	for _, hosted := range []string{originURL, mirrorURL, edgeURL} {
		must(hosted, p.sourceOwner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	// The origin holds two packages an app needs and one it does not.
	for _, pkg := range []struct{ name, dependencies, library string }{
		{"words", "", "/// The salutation.\nString salutation() => 'Hello through a proxy replica';\n"},
		{"greeter", "dependencies:\n  words: ^1.0.0\n", "import 'package:words/words.dart';\n\n/// Greets.\nString greet() => salutation();\n"},
		{"unused", "", "/// Never fetched.\nconst unused = true;\n"},
	} {
		dir := filepath.Join(private, "src", pkg.name)
		write(dir, map[string]string{
			"pubspec.yaml": "name: " + pkg.name + "\nversion: 1.0.0\ndescription: An owned cratectl package that proves Pub proxy replication.\n" +
				"repository: https://example.test/" + pkg.name + "\npublish_to: " + originURL + "\nenvironment:\n  sdk: ^3.0.0\n" + pkg.dependencies,
			"LICENSE": "Owned test fixture; no rights are granted.\n", "README.md": "# " + pkg.name + "\n", "CHANGELOG.md": "## 1.0.0\n",
			"lib/" + pkg.name + ".dart": pkg.library,
		})
		if out := must(originURL, p.sourceOwner, dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("publish to the origin", pkg.name, out)
		}
	}
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet());\n",
	})
	resolve := func(hosted, token string) (string, error) {
		_ = os.Remove(filepath.Join(app, "pubspec.lock"))
		if out, err := run(hosted, token, app, "pub", "get"); err != nil {
			return out, err
		}
		return run(hosted, token, app, "run", "bin/app.dart")
	}
	// Stock dart fills the proxy's cache with greeter and words only.
	if out, err := resolve(mirrorURL, p.sourceOwner); err != nil || strings.TrimSpace(out) != "Hello through a proxy replica" {
		t.Fatal("resolve through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass copies the two cached archives", got)
	}
	if out, err := resolve(edgeURL, p.replicaReader); err != nil || strings.TrimSpace(out) != "Hello through a proxy replica" {
		t.Fatal("resolve from the replica", err, out)
	}
	if w := nugetHTTP(t, p.rs, p.replicaReader, "GET", "/pub/"+edge+"/api/packages/unused", nil, ""); w.Code != 404 {
		t.Fatal("a package no client fetched through the proxy reached the replica", w.Code)
	}
	for path := range p.artifacts(mirror) {
		if !strings.HasPrefix(path, "packages/") || !strings.Contains(path, "/versions/") {
			t.Fatal("the proxy's feed names a path a hosted repository would not serve", path)
		}
	}
	// A denial at the proxy withdraws the archive from the replica.
	digest := p.artifacts(mirror)["packages/words/versions/1.0.0.tar.gz"]
	if digest == "" {
		t.Fatal("the proxy's feed lacks the cached words archive", p.artifacts(mirror))
	}
	p.deny(mirror, "sha256/"+digest+"/words-1.0.0.tar.gz", digest)
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := resolve(edgeURL, p.replicaReader); err == nil {
		t.Fatal("resolved a dependency denied at the proxy from the replica", out)
	}
}

// A Pub group's owned archives replicate to a hosted replica (ADR 0202).
// Both hosted members of a source-tenant group publish words and greeter with
// different bytes. The group owns words by its explicit namespace owner, the
// second member, and greeter by its first holder, the first member; extras
// lives only in the second. A replica in another tenant pulls the group's
// feed, which names exactly the owners' archives, read one entry a page as
// well as whole, and stock dart resolves and runs an app from the replica
// with the owners' bytes. A denial at an owner withdraws its archive from the
// replica.
func TestReplicationPullsPubGroupPackagesWithStockDart(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "pub-group-replica", false, false)
	defer done()
	const team, shared, group, edge = "pub-team", "pub-shared", "pub-all", "pub-edge"
	teamURL, sharedURL, edgeURL := p.base+"/pub/"+team, p.base+"/pub/"+shared, p.rbase+"/pub/"+edge
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: team, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: shared, Format: store.PubFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: group, Format: store.PubFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{team, shared}, NamespaceOwners: map[string]string{"words/": shared}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.PubFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + group + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	private := t.TempDir()
	caches := 0
	run := func(hosted, token, dir string, args ...string) (string, error) {
		t.Helper()
		caches++
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache-"+strconv.Itoa(caches)),
			"PUB_HOSTED_URL=" + hosted, "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(hosted, token, dir string, args ...string) string {
		t.Helper()
		out, err := run(hosted, token, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	for _, hosted := range []string{teamURL, sharedURL, edgeURL} {
		must(hosted, p.sourceOwner, private, "pub", "token", "add", hosted, "--env-var", "CRATECTL_PUB_TOKEN")
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	// Each member publishes its own bytes; only the owners' reach the replica.
	for _, pkg := range []struct{ member, url, name, dependencies, library string }{
		{team, teamURL, "words", "", "/// The salutation.\nString salutation() => 'Hello from a shadowed copy';\n"},
		{team, teamURL, "greeter", "dependencies:\n  words: ^1.0.0\n", "import 'package:words/words.dart';\n\n/// Greets.\nString greet() => salutation();\n"},
		{shared, sharedURL, "words", "", "/// The salutation.\nString salutation() => 'Hello from the namespace owner';\n"},
		{shared, sharedURL, "greeter", "", "/// Never served through the group.\nString greet() => 'A shadowed greeter';\n"},
		{shared, sharedURL, "extras", "", "/// An extra.\nconst extra = 'with extras';\n"},
	} {
		dir := filepath.Join(private, "src", pkg.member, pkg.name)
		write(dir, map[string]string{
			"pubspec.yaml": "name: " + pkg.name + "\nversion: 1.0.0\ndescription: An owned cratectl package that proves Pub group replication.\n" +
				"repository: https://example.test/" + pkg.name + "\npublish_to: " + pkg.url + "\nenvironment:\n  sdk: ^3.0.0\n" + pkg.dependencies,
			"LICENSE": "Owned test fixture; no rights are granted.\n", "README.md": "# " + pkg.name + " in " + pkg.member + "\n", "CHANGELOG.md": "## 1.0.0\n",
			"lib/" + pkg.name + ".dart": pkg.library,
		})
		if out := must(pkg.url, p.sourceOwner, dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("publish to a member", pkg.member, pkg.name, out)
		}
	}
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n  extras: ^1.0.0\n",
		"bin/app.dart": "import 'package:extras/extras.dart';\nimport 'package:greeter/greeter.dart';\n\nvoid main() => print('${greet()} $extra');\n",
	})
	resolve := func(hosted, token string) (string, error) {
		_ = os.Remove(filepath.Join(app, "pubspec.lock"))
		if out, err := run(hosted, token, app, "pub", "get"); err != nil {
			return out, err
		}
		return run(hosted, token, app, "run", "bin/app.dart")
	}
	const want = "Hello from the namespace owner with extras"
	// The group's feed names the owners' archives only, whole or a page at a
	// time across paths both members hold.
	words, greeter, extras := "packages/words/versions/1.0.0.tar.gz", "packages/greeter/versions/1.0.0.tar.gz", "packages/extras/versions/1.0.0.tar.gz"
	teamFiles, sharedFiles := p.artifacts(team), p.artifacts(shared)
	if teamFiles[words] == sharedFiles[words] || teamFiles[greeter] == sharedFiles[greeter] {
		t.Fatal("the members' archives were meant to differ", teamFiles, sharedFiles)
	}
	owned := map[string]string{extras: sharedFiles[extras], greeter: teamFiles[greeter], words: sharedFiles[words]}
	whole, paged := p.feedPages(group, store.ReplicationPageLimit), p.feedPages(group, 1)
	if len(whole) != 3 || len(paged) != 3 {
		t.Fatal("the group's feed does not name the three owned archives", whole, paged)
	}
	for n, e := range whole {
		if e.State != "present" || owned[e.Path] == "" || e.Digest != owned[e.Path] || paged[n].Path != e.Path || paged[n].Digest != e.Digest {
			t.Fatal("the group's feed names an archive its owner does not hold", n, e, paged[n], owned)
		}
	}
	if got := p.replicate(edge); got["copied"] != 3 {
		t.Fatal("first pass copies the owners' three archives", got)
	}
	if out, err := resolve(edgeURL, p.replicaReader); err != nil || strings.TrimSpace(out) != want {
		t.Fatal("resolve from the replica of the group", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 0 || got["unchanged"] != 3 {
		t.Fatal("a second pass changed the replica", got)
	}
	// A denial at the owner withdraws its archive from the replica.
	p.deny(shared, words, sharedFiles[words])
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := resolve(edgeURL, p.replicaReader); err == nil {
		t.Fatal("resolved a dependency denied at its owner from the replica", out)
	}
}
