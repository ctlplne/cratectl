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
	for user, token := range tokens {
		settings := map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registryOf(user), "supportsAvailability": false}},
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
