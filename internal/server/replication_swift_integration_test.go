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
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock SwiftPM publishes a package and a dependent one to a source tenant's
// registry; a replica in another tenant pulls them, and stock SwiftPM
// resolves, builds and runs an application against the replica. The replica
// refuses publication, and a source denial of the dependency makes a fresh
// resolution fail.
func TestReplicationPullsSwiftPackagesWithStockSwiftPM(t *testing.T) {
	replicationSwiftJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsSwiftPackagesWithStockSwiftPM(t *testing.T) {
	replicationSwiftJourney(t, true)
}

func replicationSwiftJourney(t *testing.T, installations bool) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "swift-replica", false, installations)
	defer done()
	const repo = "swiftpkgs"
	p.repositories(repo, store.SwiftFormat)
	// The replica's users address the replica's installation.
	registryOf := func(user string) string {
		if user == "publisher" {
			return p.base + "/swift/" + repo
		}
		return p.rbase + "/swift/" + repo
	}
	private := t.TempDir()
	tokens := map[string]string{"publisher": p.sourceOwner, "consumer": p.replicaReader, "replica-admin": p.replicaAdmin}
	home := func(user string) string { return filepath.Join(private, "home", user) }
	global := func(user string) []string {
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home(user), ".netrc"), "--config-path", filepath.Join(home(user), "config"),
			"--security-path", filepath.Join(home(user), "security"), "--cache-path", filepath.Join(home(user), "cache")}
	}
	run := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home(user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("write", path, err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(private, "tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	// The publisher signs every release with its own code signing chain; the
	// source repository's signature policy trusts its root, and the consumer
	// requires valid signatures, so the replica must serve them unchanged.
	fixture, err := crypt.NewCodeSigningFixture("Replica Publisher")
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(private, "keys")
	write(keys, map[string]string{"key.p8.der": string(fixture.KeyPKCS8), "leaf.der": string(fixture.LeafDER), "root.der": string(fixture.RootDER), "trust/root.cer": string(fixture.RootDER)})
	policy, err := json.Marshal(map[string]any{"policy": map[string]any{"swift_certificates": []string{fixture.RootPEM}, "require_signed": true}})
	if err != nil {
		t.Fatal(err)
	}
	if w := nugetHTTP(t, p.s, p.sourceOwner, http.MethodPut, "/api/v1/repositories/"+repo+"/signature-policy", policy, "application/json", "Idempotency-Key", "swift-replica-policy"); w.Code != 200 {
		t.Fatal("source signature policy", w.Code, w.Body.String())
	}
	// Stock login refuses a non-HTTPS registry, so each user gets what login
	// records for a token credential.
	authentication := map[string]any{}
	for _, host := range p.hosts() {
		authentication[host] = map[string]any{"type": "token"}
	}
	for user, token := range tokens {
		settings := map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registryOf(user), "supportsAvailability": false}},
			"authentication": authentication}
		if user == "consumer" {
			settings["security"] = map[string]any{"default": map[string]any{"signing": map[string]any{
				"onUnsigned": "error", "onUntrustedCertificate": "error", "trustedRootCertificatesPath": filepath.Join(keys, "trust"), "includeDefaultTrustedRootCertificates": false,
				"validationChecks": map[string]any{"certificateExpiration": "enabled", "certificateRevocation": "disabled"}}}}
		}
		config, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		write(home(user), map[string]string{"config/registries.json": string(config), ".netrc": p.netrc("token", token)})
	}
	version, _ := run("publisher", private, "--version")
	t.Logf("stock %s", strings.SplitN(version, "\n", 2)[0])
	source := func(name, body, dependency string) string {
		dir := filepath.Join(private, "source", name)
		files := map[string]string{"Sources/" + name + "/" + name + ".swift": body}
		if dependency == "" {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])], targets: [.target(name: \"" + name + "\")])\n"
		} else {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])],\n  dependencies: [.package(id: \"" + dependency + "\", from: \"1.0.0\")],\n  targets: [.target(name: \"" + name + "\", dependencies: [.product(name: \"Words\", package: \"" + dependency + "\")])])\n"
		}
		write(dir, files)
		return dir
	}
	publish := func(user, id, dir string) (string, error) {
		scratch := filepath.Join(private, "scratch", id+"-"+user)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{"package-registry"}, global(user)...), "publish", id, "1.0.0", "--url", registryOf(user), "--scratch-directory", scratch, "--allow-insecure-http",
			"--private-key-path", filepath.Join(keys, "key.p8.der"), "--cert-chain-paths", filepath.Join(keys, "leaf.der"), filepath.Join(keys, "root.der"))
		return run(user, dir, args...)
	}
	words := source("Words", "public let salutation = \"Hello from a replica\"\n", "")
	for id, dir := range map[string]string{"example.words": words, "example.greeter": source("Greeter", "import Words\npublic func greet() -> String { salutation }\n", "example.words")} {
		if out, err := publish("publisher", id, dir); err != nil {
			t.Fatal("publish", id, err, out)
		}
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	apps := 0
	resolve := func() (string, string, error) {
		apps++
		app := filepath.Join(private, "app", strings.Repeat("x", apps))
		write(app, map[string]string{
			"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
			"Sources/App/main.swift": "import Greeter\nprint(greet())\n",
		})
		out, err := run("consumer", app, append(append([]string{"package"}, global("consumer")...), "resolve")...)
		return app, out, err
	}
	app, out, err := resolve()
	if err != nil {
		t.Fatal("resolve from the replica", err, out)
	}
	if out, err := run("consumer", app, append(append([]string{"run"}, global("consumer")...), "App")...); err != nil || !strings.Contains(out, "Hello from a replica") {
		t.Fatal("run against the replica", err, out)
	}
	if out, err := publish("replica-admin", "example.words", words); err == nil {
		t.Fatal("publish to a replica accepted", out)
	}

	// A source denial of the dependency withdraws it from the replica.
	denied := false
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "words") && strings.HasSuffix(path, ".zip") {
			p.deny(repo, path, digest)
			denied = true
		}
	}
	if !denied {
		t.Fatal("source holds no words archive", p.artifacts(repo))
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := resolve(); err == nil {
		t.Fatal("resolved a dependency withdrawn at the source", out)
	}
}

// A Swift proxy's cached releases replicate to a hosted replica (ADR 0197).
// Stock SwiftPM resolves an application through a source-tenant proxy of a
// hosted origin whose releases the publisher signed; the proxy, trusting the
// publisher's root, caches the two releases it fetched with their
// signatures. A replica in another tenant pulls the proxy's feed, and stock
// SwiftPM, requiring valid signatures, resolves, builds and runs the
// application from the replica. A package no client fetched through the
// proxy is not replicated, and a denial at the proxy withdraws the
// dependency from the replica.
func TestReplicationPullsSwiftProxyPackagesWithStockSwiftPM(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "swift-proxy-replica", false, false)
	defer done()
	const origin, mirror, edge = "swift-origin", "swift-mirror", "swift-edge"
	private := t.TempDir()
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("write", path, err)
			}
		}
	}
	fixture, err := crypt.NewCodeSigningFixture("Proxy Replica Publisher")
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(private, "keys")
	write(keys, map[string]string{"key.p8.der": string(fixture.KeyPKCS8), "leaf.der": string(fixture.LeafDER), "root.der": string(fixture.RootDER), "trust/root.cer": string(fixture.RootDER)})
	trusted := &store.SignaturePolicy{RequiredPredicates: []string{}, SwiftCertificates: []string{fixture.RootPEM}, RequireSigned: true}
	originURL := p.base + "/swift/" + origin + "/"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: origin, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{SignaturePolicy: trusted}})
	p.s.UpstreamCredentials[p.source.Tenant+"/swift-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: originURL}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: mirror, Format: store.SwiftFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: originURL, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "swift-origin"},
			// A cratectl origin marks downloads no-store.
			Cache: store.CacheSettings{FreshSeconds: 180, StaleSeconds: 120, NegativeSeconds: 20, AllowNoStore: true}, SignaturePolicy: trusted}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + mirror + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	registries := map[string]string{"publisher": p.base + "/swift/" + origin, "prober": p.base + "/swift/" + mirror, "consumer": p.rbase + "/swift/" + edge}
	tokens := map[string]string{"publisher": p.sourceOwner, "prober": p.sourceOwner, "consumer": p.replicaReader}
	home := func(user string) string { return filepath.Join(private, "home", user) }
	global := func(user string) []string {
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home(user), ".netrc"), "--config-path", filepath.Join(home(user), "config"),
			"--security-path", filepath.Join(home(user), "security"), "--cache-path", filepath.Join(home(user), "cache")}
	}
	run := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home(user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if err := os.MkdirAll(filepath.Join(private, "tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	// Stock login refuses a non-HTTPS registry, so each user gets what login
	// records for a token credential; the prober and the consumer require
	// valid signatures from the publisher's root.
	for user, token := range tokens {
		settings := map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registries[user], "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}}
		if user != "publisher" {
			settings["security"] = map[string]any{"default": map[string]any{"signing": map[string]any{
				"onUnsigned": "error", "onUntrustedCertificate": "error", "trustedRootCertificatesPath": filepath.Join(keys, "trust"), "includeDefaultTrustedRootCertificates": false,
				"validationChecks": map[string]any{"certificateExpiration": "enabled", "certificateRevocation": "disabled"}}}}
		}
		config, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		write(home(user), map[string]string{"config/registries.json": string(config), ".netrc": "machine 127.0.0.1 login token password " + token + "\n"})
	}
	source := func(name, body, dependency string) string {
		dir := filepath.Join(private, "source", name)
		files := map[string]string{"Sources/" + name + "/" + name + ".swift": body}
		if dependency == "" {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])], targets: [.target(name: \"" + name + "\")])\n"
		} else {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])],\n  dependencies: [.package(id: \"" + dependency + "\", from: \"1.0.0\")],\n  targets: [.target(name: \"" + name + "\", dependencies: [.product(name: \"Words\", package: \"" + dependency + "\")])])\n"
		}
		write(dir, files)
		return dir
	}
	for id, dir := range map[string]string{"example.words": source("Words", "public let salutation = \"Hello through a proxy replica\"\n", ""),
		"example.greeter": source("Greeter", "import Words\npublic func greet() -> String { salutation }\n", "example.words"),
		"example.unused":  source("Unused", "public let unused = true\n", "")} {
		scratch := filepath.Join(private, "scratch", id)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{"package-registry"}, global("publisher")...), "publish", id, "1.0.0", "--url", registries["publisher"], "--scratch-directory", scratch, "--allow-insecure-http",
			"--private-key-path", filepath.Join(keys, "key.p8.der"), "--cert-chain-paths", filepath.Join(keys, "leaf.der"), filepath.Join(keys, "root.der"))
		if out, err := run("publisher", dir, args...); err != nil {
			t.Fatal("publish to the origin", id, err, out)
		}
	}
	apps := 0
	resolve := func(user string) (string, error) {
		apps++
		app := filepath.Join(private, "app", strings.Repeat("x", apps))
		write(app, map[string]string{
			"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
			"Sources/App/main.swift": "import Greeter\nprint(greet())\n",
		})
		if out, err := run(user, app, append(append([]string{"package"}, global(user)...), "resolve")...); err != nil {
			return out, err
		}
		return run(user, app, append(append([]string{"run"}, global(user)...), "App")...)
	}
	// Stock SwiftPM fills the proxy's cache with greeter and words only.
	if out, err := resolve("prober"); err != nil || !strings.Contains(out, "Hello through a proxy replica") {
		t.Fatal("resolve and run through the proxy", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 2 {
		t.Fatal("first pass copies the two cached releases", got)
	}
	if out, err := resolve("consumer"); err != nil || !strings.Contains(out, "Hello through a proxy replica") {
		t.Fatal("resolve, verify and run from the replica", err, out)
	}
	if w := nugetHTTP(t, p.rs, p.replicaReader, http.MethodGet, "/swift/"+edge+"/example/unused", nil, "application/vnd.swift.registry.v1+json"); w.Code != 404 {
		t.Fatal("a package no client fetched through the proxy reached the replica", w.Code)
	}
	// A denial at the proxy withdraws the dependency from the replica.
	const words = "packages/example/words/1.0.0.zip"
	digest := p.artifacts(mirror)[words]
	if digest == "" {
		t.Fatal("the proxy's feed lacks the cached words release", p.artifacts(mirror))
	}
	p.deny(mirror, words, digest)
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := resolve("consumer"); err == nil {
		t.Fatal("resolved a dependency denied at the proxy from the replica", out)
	}
}

// A Swift group's owned releases replicate to a hosted replica (ADR 0202).
// Both hosted members of a source-tenant group publish signed releases of
// example.words and example.greeter with different bytes. The group owns
// example.words by its explicit namespace owner, the second member, and
// example.greeter by its first holder, the first member; example.extras lives
// only in the second. A replica in another tenant pulls the group's feed,
// which names exactly the owners' releases, read one entry a page as well as
// whole, and stock SwiftPM, requiring valid signatures, resolves, builds and
// runs an application from the replica with the owners' bytes. A denial at an
// owner withdraws its release from the replica.
func TestReplicationPullsSwiftGroupPackagesWithStockSwiftPM(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "swift-group-replica", false, false)
	defer done()
	const team, shared, group, edge = "swift-team", "swift-shared", "swift-all", "swift-edge"
	private := t.TempDir()
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("write", path, err)
			}
		}
	}
	fixture, err := crypt.NewCodeSigningFixture("Group Replica Publisher")
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(private, "keys")
	write(keys, map[string]string{"key.p8.der": string(fixture.KeyPKCS8), "leaf.der": string(fixture.LeafDER), "root.der": string(fixture.RootDER), "trust/root.cer": string(fixture.RootDER)})
	trusted := &store.SignaturePolicy{RequiredPredicates: []string{}, SwiftCertificates: []string{fixture.RootPEM}, RequireSigned: true}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: team, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{SignaturePolicy: trusted}},
		store.Repository{Name: shared, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{SignaturePolicy: trusted}},
		store.Repository{Name: group, Format: store.SwiftFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{team, shared}, NamespaceOwners: map[string]string{"example/words/": shared}}})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: edge, Format: store.SwiftFormat, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + group + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
	registries := map[string]string{team: p.base + "/swift/" + team, shared: p.base + "/swift/" + shared, "consumer": p.rbase + "/swift/" + edge}
	tokens := map[string]string{team: p.sourceOwner, shared: p.sourceOwner, "consumer": p.replicaReader}
	home := func(user string) string { return filepath.Join(private, "home", user) }
	global := func(user string) []string {
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home(user), ".netrc"), "--config-path", filepath.Join(home(user), "config"),
			"--security-path", filepath.Join(home(user), "security"), "--cache-path", filepath.Join(home(user), "cache")}
	}
	run := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + home(user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if err := os.MkdirAll(filepath.Join(private, "tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	// Stock login refuses a non-HTTPS registry, so each user gets what login
	// records for a token credential; the consumer requires valid signatures
	// from the publisher's root.
	for user, token := range tokens {
		settings := map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registries[user], "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}}
		if user == "consumer" {
			settings["security"] = map[string]any{"default": map[string]any{"signing": map[string]any{
				"onUnsigned": "error", "onUntrustedCertificate": "error", "trustedRootCertificatesPath": filepath.Join(keys, "trust"), "includeDefaultTrustedRootCertificates": false,
				"validationChecks": map[string]any{"certificateExpiration": "enabled", "certificateRevocation": "disabled"}}}}
		}
		config, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		write(home(user), map[string]string{"config/registries.json": string(config), ".netrc": "machine 127.0.0.1 login token password " + token + "\n"})
	}
	source := func(member, name, body, dependency, product string) string {
		dir := filepath.Join(private, "source", member, name)
		files := map[string]string{"Sources/" + name + "/" + name + ".swift": body}
		if dependency == "" {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])], targets: [.target(name: \"" + name + "\")])\n"
		} else {
			files["Package.swift"] = "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"" + name + "\", products: [.library(name: \"" + name + "\", targets: [\"" + name + "\"])],\n  dependencies: [.package(id: \"" + dependency + "\", from: \"1.0.0\")],\n  targets: [.target(name: \"" + name + "\", dependencies: [.product(name: \"" + product + "\", package: \"" + dependency + "\")])])\n"
		}
		write(dir, files)
		return dir
	}
	// Each member publishes its own signed bytes; only the owners' reach the
	// replica.
	for _, release := range []struct{ member, id, dir string }{
		{team, "example.words", source(team, "Words", "public let salutation = \"Hello from a shadowed copy\"\n", "", "")},
		{team, "example.greeter", source(team, "Greeter", "import Words\npublic func greet() -> String { salutation }\n", "example.words", "Words")},
		{shared, "example.words", source(shared, "Words", "public let salutation = \"Hello from the namespace owner\"\n", "", "")},
		{shared, "example.greeter", source(shared, "Greeter", "public func greet() -> String { \"A shadowed greeter\" }\n", "", "")},
		{shared, "example.extras", source(shared, "Extras", "public let extra = \"with extras\"\n", "", "")},
	} {
		scratch := filepath.Join(private, "scratch", release.member, release.id)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{"package-registry"}, global(release.member)...), "publish", release.id, "1.0.0", "--url", registries[release.member], "--scratch-directory", scratch,
			"--allow-insecure-http", "--private-key-path", filepath.Join(keys, "key.p8.der"), "--cert-chain-paths", filepath.Join(keys, "leaf.der"), filepath.Join(keys, "root.der"))
		if out, err := run(release.member, release.dir, args...); err != nil {
			t.Fatal("publish to a member", release.member, release.id, err, out)
		}
	}
	apps := 0
	resolve := func() (string, error) {
		apps++
		app := filepath.Join(private, "app", strings.Repeat("x", apps))
		write(app, map[string]string{
			"Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n" +
				"  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\"), .package(id: \"example.extras\", from: \"1.0.0\")],\n" +
				"  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\"), .product(name: \"Extras\", package: \"example.extras\")])])\n",
			"Sources/App/main.swift": "import Extras\nimport Greeter\nprint(\"\\(greet()) \\(extra)\")\n",
		})
		if out, err := run("consumer", app, append(append([]string{"package"}, global("consumer")...), "resolve")...); err != nil {
			return out, err
		}
		return run("consumer", app, append(append([]string{"run"}, global("consumer")...), "App")...)
	}
	// The group's feed names the owners' releases only, whole or a page at a
	// time across paths both members hold.
	const words, greeter, extras = "packages/example/words/1.0.0.zip", "packages/example/greeter/1.0.0.zip", "packages/example/extras/1.0.0.zip"
	teamFiles, sharedFiles := p.artifacts(team), p.artifacts(shared)
	if teamFiles[words] == sharedFiles[words] || teamFiles[greeter] == sharedFiles[greeter] {
		t.Fatal("the members' releases were meant to differ", teamFiles, sharedFiles)
	}
	owned := map[string]string{extras: sharedFiles[extras], greeter: teamFiles[greeter], words: sharedFiles[words]}
	whole, paged := p.feedPages(group, store.ReplicationPageLimit), p.feedPages(group, 1)
	if len(whole) != 3 || len(paged) != 3 {
		t.Fatal("the group's feed does not name the three owned releases", whole, paged)
	}
	for n, e := range whole {
		if e.State != "present" || owned[e.Path] == "" || e.Digest != owned[e.Path] || paged[n].Path != e.Path || paged[n].Digest != e.Digest {
			t.Fatal("the group's feed names a release its owner does not hold", n, e, paged[n], owned)
		}
	}
	if got := p.replicate(edge); got["copied"] != 3 {
		t.Fatal("first pass copies the owners' three releases", got)
	}
	if out, err := resolve(); err != nil || !strings.Contains(out, "Hello from the namespace owner with extras") {
		t.Fatal("resolve, verify and run from the replica of the group", err, out)
	}
	if got := p.replicate(edge); got["copied"] != 0 || got["unchanged"] != 3 {
		t.Fatal("a second pass changed the replica", got)
	}
	// A denial at the owner withdraws its release from the replica.
	p.deny(shared, words, sharedFiles[words])
	if got := p.replicate(edge); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := resolve(); err == nil {
		t.Fatal("resolved a dependency denied at its owner from the replica", out)
	}
}
