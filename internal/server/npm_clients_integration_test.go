//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock pnpm 12.30.1 and Yarn 4.19.0, beside stock npm, use hosted and proxy
// npm repositories. npm, pnpm and Yarn each publish: words 1.0.0 and
// @acme/greeter 1.0.0 with npm, words 1.1.0 with pnpm, and greeter 1.1.0,
// which depends on words, with Yarn. Two days after the 1.0.0 versions,
// stock Yarn and pnpm with their default one-day release-age gates take
// 1.0.0 of both from the packuments' publication times (ADR 0205), hosted,
// through a group and through a proxy; before, Yarn refused every undated
// version and pnpm's gate held nothing back. pnpm and Yarn
// install greeter with its dependency, write lockfiles with the registry's
// integrity, reinstall frozen from those lockfiles with empty caches, follow
// a dist-tag Yarn added, and install the same graph through a proxy in
// another tenant. A reader cannot publish, a wrong token installs nothing,
// another tenant's repository of the same name serves only its own words,
// and a denied version leaves fresh resolutions and fails a frozen install
// that names it.
func TestNPMRepositoriesWithStockPnpmAndYarn(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required; integration never silently skips", err)
	}
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	pnpm := filepath.Join(root, ".cache/cratectl-pnpm-12.30.1/node_modules/pnpm/bin/pnpm.mjs")
	yarn := filepath.Join(root, ".cache/cratectl-yarn-4.19.0/node_modules/@yarnpkg/cli-dist/bin/yarn.js")
	for _, tool := range []string{pnpm, yarn} {
		if _, err := os.Stat(tool); err != nil {
			t.Fatal("pinned stock pnpm 12.30.1 and Yarn 4.19.0 are required", tool, err)
		}
	}
	p, done := newReplicationPair(t, "npm-clients-other")
	defer done()
	const repo = "js-hosted"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "npm", Mode: "hosted", Access: "tenant"})
	// Another tenant holds a repository of the same name with its own words
	// 1.0.0, and a proxy that reads this tenant's repository with a feed
	// reader.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: repo, Format: "npm", Mode: "hosted", Access: "tenant"})
	feed := provisionReader(t, p, "js-feed")
	p.s.UpstreamCredentials[p.replica.Tenant+"/source-npm"] = UpstreamCredential{Value: feed, AllowedURL: p.base + "/npm/"}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "js-proxy", Format: "npm", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + "/npm/" + repo + "/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-npm"},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	// A group serves the hosted repository through one endpoint.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "js-group", Format: "npm", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	reader := provisionReader(t, p, "js-reader")
	private := t.TempDir()
	runs := 0
	home := func() string {
		runs++
		dir := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	registryOf := func(name string) string { return p.base + "/npm/" + name + "/" }
	execute := func(dir, home, program string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(program, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(node) + ":" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*",
			"NPM_CONFIG_UPDATE_NOTIFIER=false", "CI=true", "YARN_ENABLE_TELEMETRY=0"}
		err := cmd.Run()
		return out.String(), err
	}
	// npmrc names the registry and a token for npm and pnpm, which both read
	// .npmrc.
	npmrc := func(home, registry, token string) {
		t.Helper()
		body := "registry=" + registry + "\n" + strings.TrimPrefix(registry, "http:") + ":_authToken=" + token + "\nfund=false\naudit=false\nupdate-notifier=false\n"
		if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runNPM := func(dir, token, registry string, args ...string) (string, error) {
		h := home()
		npmrc(h, registry, token)
		return execute(dir, h, npm, append(args, "--cache", filepath.Join(h, "cache"))...)
	}
	runPNPM := func(dir, token, registry string, args ...string) (string, error) {
		h := home()
		npmrc(h, registry, token)
		return execute(dir, h, node, append([]string{pnpm}, append(args, "--store-dir", filepath.Join(h, "store"))...)...)
	}
	// yarnrc configures a Yarn project for one registry: the token, the
	// loopback HTTP registry, a node_modules layout, a private cache and,
	// unless gated, no release-age gate, since most fixtures are seconds old.
	yarnrc := func(dir, h, registry, token string, gated bool) {
		t.Helper()
		body := "npmRegistryServer: \"" + registry + "\"\nnpmAlwaysAuth: true\nnpmAuthToken: \"" + token + "\"\nunsafeHttpWhitelist:\n  - \"127.0.0.1\"\n" +
			"nodeLinker: node-modules\nenableTelemetry: false\nenableGlobalCache: false\nenableImmutableInstalls: false\ncacheFolder: \"" + filepath.Join(h, "yarn-cache") + "\"\n"
		if !gated {
			body += "npmMinimalAgeGate: 0\n"
		}
		if err := os.WriteFile(filepath.Join(dir, ".yarnrc.yml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	yarnWith := func(gated bool) func(dir, token, registry string, args ...string) (string, error) {
		return func(dir, token, registry string, args ...string) (string, error) {
			h := home()
			yarnrc(dir, h, registry, token, gated)
			return execute(dir, h, node, append([]string{yarn}, args...)...)
		}
	}
	runYarn, runGatedYarn := yarnWith(false), yarnWith(true)
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err, out)
		}
		return out
	}
	write := func(dir string, files map[string]string) string {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600) != nil {
				t.Fatal("write", name, err)
			}
		}
		return dir
	}
	manifest := func(name, version string, dependencies map[string]string) string {
		raw, _ := json.Marshal(map[string]any{"name": name, "version": version, "main": "index.js", "license": "MIT",
			"description": "cratectl JavaScript client fixture", "dependencies": dependencies})
		return string(raw)
	}
	words := func(source, version, greeting string) string {
		return write(filepath.Join(private, source, "words-"+version), map[string]string{
			"package.json": manifest("words", version, nil), "index.js": "module.exports = '" + greeting + "';\n"})
	}
	greeter := func(version string) string {
		return write(filepath.Join(private, "src", "greeter-"+version), map[string]string{
			"package.json": manifest("@acme/greeter", version, map[string]string{"words": "^1.0.0"}),
			"index.js":     "module.exports = () => require('words') + ' from greeter " + version + "';\n"})
	}
	registry := registryOf(repo)
	t.Logf("stock npm %s, pnpm %s, Yarn %s", strings.TrimSpace(must(runNPM(private, p.sourceOwner, registry, "--version"))),
		strings.TrimSpace(must(runPNPM(private, p.sourceOwner, registry, "--version"))), strings.TrimSpace(must(execute(private, home(), node, yarn, "--version"))))

	// Each client publishes: npm words 1.0.0 and greeter 1.0.0, pnpm words
	// 1.1.0, Yarn greeter 1.1.0. The other tenant publishes its own words.
	must(runNPM(words("src", "1.0.0", "Hello 1.0"), p.sourceOwner, registry, "publish"))
	must(runNPM(greeter("1.0.0"), p.sourceOwner, registry, "publish", "--access", "public"))
	if out, err := runPNPM(words("src", "1.1.0", "Hello 1.1"), reader, registry, "publish", "--no-git-checks"); err == nil {
		t.Fatal("a reader published with pnpm", out)
	}
	must(runPNPM(words("src", "1.1.0", "Hello 1.1"), p.sourceOwner, registry, "publish", "--no-git-checks"))
	// Yarn packs only an installed project.
	must(runYarn(greeter("1.1.0"), p.sourceOwner, registry, "install"))
	must(runYarn(greeter("1.1.0"), p.sourceOwner, registry, "npm", "publish", "--access", "public"))
	must(runYarn(greeter("1.1.0"), p.sourceOwner, registry, "npm", "tag", "add", "words@1.0.0", "stable"))
	must(runNPM(words("other", "1.0.0", "Hello from the other tenant"), p.replicaAdmin, registry, "publish"))

	// app is a project that installs greeter or words with pnpm or Yarn and
	// prints what it got. Most fixtures are seconds old, so pnpm's release
	// age gate is off unless a check removes the setting.
	app := func(name string, dependencies map[string]string) string {
		return write(filepath.Join(private, "app-"+name), map[string]string{"package.json": manifest("app-"+name, "1.0.0", dependencies),
			"pnpm-workspace.yaml": "minimumReleaseAge: 0\n",
			"main.js":             "const m = Object.keys(require('./package.json').dependencies)[0] === 'words' ? require('words') : require('@acme/greeter')();\nconsole.log(m);\n"})
	}
	run := func(dir string) string {
		return strings.TrimSpace(must(execute(dir, home(), node, "main.js")))
	}
	greeterApp := map[string]string{"@acme/greeter": "^1.0.0"}

	// Two days later for the 1.0.0 versions, the clients' default one-day
	// release-age gates read the packuments' publication times and take
	// 1.0.0 of both, hosted and through the proxy, whose first catalog read
	// happens here.
	stored := p.artifacts(repo)
	var older []string
	for path := range stored {
		if strings.HasSuffix(path, "-1.0.0.tgz") {
			older = append(older, path)
		}
	}
	if len(older) != 2 {
		t.Fatal("the 1.0.0 archives", stored)
	}
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=created_at-interval '2 days' WHERE tenant=$1 AND repository=$2 AND path=ANY($3::text[])`, p.source.Tenant, repo, older); err != nil {
		t.Fatal(err)
	}
	_ = owner.Close(ctx)
	proxy, group := registryOf("js-proxy"), registryOf("js-group")
	for name, install := range map[string]func(string) (string, error){
		"yarn-gated":       func(dir string) (string, error) { return runGatedYarn(dir, reader, registry, "install") },
		"yarn-gated-group": func(dir string) (string, error) { return runGatedYarn(dir, reader, group, "install") },
		"yarn-gated-proxy": func(dir string) (string, error) { return runGatedYarn(dir, p.replicaReader, proxy, "install") },
		"pnpm-gated": func(dir string) (string, error) {
			if err := os.Remove(filepath.Join(dir, "pnpm-workspace.yaml")); err != nil {
				t.Fatal(err)
			}
			return runPNPM(dir, reader, registry, "install")
		},
	} {
		dir := app(name, greeterApp)
		must(install(dir))
		if got := run(dir); got != "Hello 1.0 from greeter 1.0.0" {
			t.Fatal("a release-age gate took a version published moments ago", name, got)
		}
	}

	pnpmApp := app("pnpm", greeterApp)
	must(runPNPM(pnpmApp, reader, registry, "install"))
	if got := run(pnpmApp); got != "Hello 1.1 from greeter 1.1.0" {
		t.Fatal("pnpm install", got)
	}
	lock, err := os.ReadFile(filepath.Join(pnpmApp, "pnpm-lock.yaml"))
	if err != nil || !strings.Contains(string(lock), "words@1.1.0") || !strings.Contains(string(lock), "integrity: sha512-") {
		t.Fatal("pnpm lockfile", err, string(lock))
	}
	yarnApp := app("yarn", greeterApp)
	must(runYarn(yarnApp, reader, registry, "install"))
	if got := run(yarnApp); got != "Hello 1.1 from greeter 1.1.0" {
		t.Fatal("yarn install", got)
	}
	yarnLock, err := os.ReadFile(filepath.Join(yarnApp, "yarn.lock"))
	if err != nil || !strings.Contains(string(yarnLock), "words@npm:1.1.0") || !strings.Contains(string(yarnLock), "checksum:") {
		t.Fatal("yarn lockfile", err, string(yarnLock))
	}
	// Frozen reinstalls with empty caches fetch the locked bytes again.
	clearInstalls := func() {
		t.Helper()
		for _, dir := range []string{pnpmApp, yarnApp} {
			if err := os.RemoveAll(filepath.Join(dir, "node_modules")); err != nil {
				t.Fatal(err)
			}
		}
	}
	clearInstalls()
	must(runPNPM(pnpmApp, reader, registry, "install", "--frozen-lockfile"))
	must(runYarn(yarnApp, reader, registry, "install", "--immutable"))
	for _, dir := range []string{pnpmApp, yarnApp} {
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("frozen reinstall", dir, got)
		}
	}
	// A dist-tag Yarn added resolves through both clients.
	tagged := map[string]string{"@acme/greeter": "1.0.0", "words": "stable"}
	for name, install := range map[string]func(string) (string, error){
		"pnpm-tag": func(dir string) (string, error) { return runPNPM(dir, reader, registry, "install") },
		"yarn-tag": func(dir string) (string, error) { return runYarn(dir, reader, registry, "install") },
	} {
		dir := app(name, tagged)
		must(install(dir))
		if got, err := os.ReadFile(filepath.Join(dir, "node_modules", "words", "package.json")); err != nil || !strings.Contains(string(got), `"version":"1.0.0"`) {
			t.Fatal("dist-tag resolution", name, err, string(got))
		}
	}
	// Authorization and tenancy: a wrong token installs nothing, and the
	// other tenant's repository of the same name serves its own words and
	// none of this tenant's packages.
	if out, err := runPNPM(app("pnpm-wrong", greeterApp), "not-a-valid-token-for-this-registry-0000", registry, "install"); err == nil {
		t.Fatal("pnpm installed with a wrong token", out)
	}
	if out, err := runYarn(app("yarn-other", greeterApp), p.replicaReader, registry, "install"); err == nil {
		t.Fatal("another tenant installed this tenant's package with yarn", out)
	}
	for name, install := range map[string]func(string) (string, error){
		"pnpm-other-words": func(dir string) (string, error) { return runPNPM(dir, p.replicaReader, registry, "install") },
		"yarn-other-words": func(dir string) (string, error) { return runYarn(dir, p.replicaReader, registry, "install") },
		"pnpm-words":       func(dir string) (string, error) { return runPNPM(dir, reader, registry, "install") },
	} {
		dir := app(name, map[string]string{"words": "^1.0.0"})
		must(install(dir))
		want := "Hello from the other tenant"
		if name == "pnpm-words" {
			want = "Hello 1.1"
		}
		if got := run(dir); got != want {
			t.Fatal("same coordinates in two tenants", name, got)
		}
	}
	// The same graph through the group and through the proxy in the other
	// tenant.
	for name, install := range map[string]func(string) (string, error){
		"pnpm-group": func(dir string) (string, error) { return runPNPM(dir, reader, group, "install") },
		"yarn-group": func(dir string) (string, error) { return runYarn(dir, reader, group, "install") },
		"pnpm-proxy": func(dir string) (string, error) { return runPNPM(dir, p.replicaReader, proxy, "install") },
		"yarn-proxy": func(dir string) (string, error) { return runYarn(dir, p.replicaReader, proxy, "install") },
	} {
		dir := app(name, greeterApp)
		must(install(dir))
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("install through a group or proxy", name, got)
		}
	}
	frozenGroupCheck(t, p, "npm", repo, func(group, token string) func() error {
		dir := app("pnpm-locked", greeterApp)
		must(runPNPM(dir, token, registryOf(group), "install", "--lockfile-only"))
		return func() error {
			if err := os.RemoveAll(filepath.Join(dir, "node_modules")); err != nil {
				t.Fatal(err)
			}
			_, err := runPNPM(dir, token, registryOf(group), "install", "--frozen-lockfile")
			if err == nil && run(dir) != "Hello 1.1 from greeter 1.1.0" {
				t.Fatal("wrong locked dependency graph")
			}
			return err
		}
	})
	// Fresh client directories and package stores keep the proxy responsible
	// for serving both the index and dependency tarballs during an outage.
	staleWindowCheck(t, p, "js-proxy", func(name string) {
		dir := app("pnpm-outage-"+strconv.Itoa(runs), greeterApp)
		must(runPNPM(dir, p.replicaReader, registryOf(name), "install"))
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("pnpm through a revalidating proxy", got)
		}
	})
	// Policy: denying words 1.1.0 leaves fresh resolutions on 1.0.0 and fails
	// frozen installs whose lockfiles name it.
	path := ""
	for candidate := range stored {
		if strings.HasPrefix(candidate, "words/-/") && strings.HasSuffix(candidate, "-1.1.0.tgz") {
			path = candidate
		}
	}
	if path == "" {
		t.Fatal("words 1.1.0 was not stored", stored)
	}
	p.deny(repo, path, stored[path])
	for name, install := range map[string]func(string) (string, error){
		"pnpm-denied": func(dir string) (string, error) { return runPNPM(dir, reader, registry, "install") },
		"yarn-denied": func(dir string) (string, error) { return runYarn(dir, reader, registry, "install") },
	} {
		dir := app(name, greeterApp)
		must(install(dir))
		if got := run(dir); got != "Hello 1.0 from greeter 1.1.0" {
			t.Fatal("a denied version was resolved", name, got)
		}
	}
	clearInstalls()
	if out, err := runPNPM(pnpmApp, reader, registry, "install", "--frozen-lockfile"); err == nil {
		t.Fatal("pnpm installed a denied version from its lockfile", out)
	}
	if out, err := runYarn(yarnApp, reader, registry, "install", "--immutable"); err == nil {
		t.Fatal("yarn installed a denied version from its lockfile", out)
	}
	pairDecide(t, p, repo, path, "allowed")
	clearInstalls()
	must(runPNPM(pnpmApp, reader, registry, "install", "--frozen-lockfile"))
	must(runYarn(yarnApp, reader, registry, "install", "--immutable"))
	for _, dir := range []string{pnpmApp, yarnApp} {
		if got := run(dir); got != "Hello 1.1 from greeter 1.1.0" {
			t.Fatal("frozen install after allowing the dependency", got)
		}
	}
	for path, original := range map[string][]byte{
		filepath.Join(pnpmApp, "pnpm-lock.yaml"): lock,
		filepath.Join(yarnApp, "yarn.lock"):      yarnLock,
	} {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
			t.Fatal("policy denial and recovery changed the lockfile", path, err)
		}
	}
}
