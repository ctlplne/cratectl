//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock npm with only a selected scope of a restricted repository: it
// installs and publishes inside the scope and nothing outside it, finds only
// the scope by search, reaches the scope through a group, and loses it when the
// selector is revoked.
func TestSelectorsScopeNPMPackagesWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWithIdentity(t, "npm-selectors-other")
	defer done()
	p.s.PublicURL = p.base
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "npm-vault", Format: "npm", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "npm-all", Format: "npm", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"npm-vault"}}})
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "scope-reader", "reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "scope-writer", "writer")
	private := t.TempDir()
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		config := filepath.Join(t.TempDir(), "npmrc")
		address := p.base + "/npm/" + repo + "/"
		if err := os.WriteFile(config, []byte("registry="+address+"\n"+strings.TrimPrefix(address, "https:")+":_authToken="+token+"\ncafile="+p.caFile+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, npm, append(args, "--userconfig", config, "--cache", filepath.Join(t.TempDir(), "cache"), "--ignore-scripts")...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	publish := func(token, name, version string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		if os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"`+name+`","version":"`+version+`","main":"index.js"}`), 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "index.js"), []byte("module.exports = '"+name+"@"+version+"'\n"), 0600) != nil {
			t.Fatal("package source")
		}
		return run(token, "npm-vault", dir, "publish")
	}
	for _, name := range []string{"@acme/words", "@acmeish/words", "secret"} {
		if out, err := publish(p.sourceOwner, name, "1.0.0"); err != nil {
			t.Fatal("publish", name, err, out)
		}
	}
	install := func(why, token, repo, name string, want bool) {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","version":"1.0.0"}`), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := run(token, repo, dir, "install", name)
		if !want {
			if err == nil {
				t.Fatal(why, name, "was installed", out)
			}
			return
		}
		if err != nil {
			t.Fatal(why, name, err, out)
		}
		base, _, _ := strings.Cut(strings.TrimPrefix(name, "@"), "@")
		if strings.HasPrefix(name, "@") {
			base = "@" + base
		}
		if got := string(mustRead(t, filepath.Join(dir, "node_modules", base, "index.js"))); !strings.Contains(got, base+"@") {
			t.Fatal(why, "wrong bytes", got)
		}
	}
	selectors := func(actor string, list ...store.PathSelector) {
		t.Helper()
		if err := p.s.DB.SetPathGrants(t.Context(), p.source, "npm-vault", actor, list); err != nil {
			t.Fatal(err)
		}
	}
	get := func(token, path string) int {
		t.Helper()
		return galleryRequest(p.s, token, "GET", path, nil).Code
	}

	install("before a selector", reader, "npm-vault", "@acme/words", false)
	selectors("scope-reader", store.PathSelector{Selector: "@acme/"})
	install("inside the scope", reader, "npm-vault", "@acme/words@1.0.0", true)
	install("through a group", reader, "npm-all", "@acme/words", true)
	for _, name := range []string{"@acmeish/words", "secret"} {
		install("outside the scope", reader, "npm-vault", name, false)
		install("outside the scope through a group", reader, "npm-all", name, false)
	}
	for _, path := range []string{"secret", "secret/1.0.0", "secret/-/secret-1.0.0.tgz", "-/package/secret/dist-tags", "@acme/words/-/../../../secret/-/secret-1.0.0.tgz",
		"@acme/..%2f..%2fsecret", "-/v1/search?text=words", "-/npm/v1/attestations/@acme/words@1.0.0"} {
		if code := get(reader, "/npm/npm-vault/"+path); code == 200 {
			t.Fatal("a selected reader read outside its scope", path)
		}
	}
	if code := get(reader, "/npm/npm-vault/-/package/@acme/words/dist-tags"); code != 200 {
		t.Fatal("dist-tags inside the scope", code)
	}
	for query, want := range map[string]int{"q=words": 1, "q=secret": 0, "q=npm-vault": 1, "package=@acme/words&format=npm": 1, "package=@acmeish/words": 0, "package=secret": 0} {
		if w := galleryRequest(p.s, reader, "GET", "/api/v1/search?"+query, nil); w.Code != 200 || strings.Count(w.Body.String(), `"repository":"npm-vault"`) != want {
			t.Fatal("search did not follow the selector", query, want, w.Code, w.Body.String())
		}
	}

	if out, err := publish(writer, "@acme/tools", "1.0.0"); err == nil {
		t.Fatal("published without a selector", out)
	}
	selectors("scope-writer", store.PathSelector{Selector: "@acme/tools/", Write: true}, store.PathSelector{Selector: "@acme/"})
	if out, err := publish(writer, "@acme/tools", "1.0.0"); err != nil {
		t.Fatal("publish inside a writable scope", err, out)
	}
	if out, err := run(writer, "npm-vault", private, "dist-tag", "add", "@acme/tools@1.0.0", "stable"); err != nil {
		t.Fatal("tag inside a writable scope", err, out)
	}
	for _, name := range []string{"@acme/words", "secret"} {
		if out, err := publish(writer, name, "2.0.0"); err == nil {
			t.Fatal("published outside the writable scope", name, out)
		}
	}
	if out, err := run(writer, "npm-vault", private, "dist-tag", "add", "@acme/words@1.0.0", "stable"); err == nil {
		t.Fatal("tagged a read-only package", out)
	}
	install("another actor's publication", reader, "npm-vault", "@acme/tools@stable", true)

	selectors("scope-reader", store.PathSelector{Selector: `csel:format == "npm" and path =~ "/@acme/words/.*"`})
	install("an expression", reader, "npm-vault", "@acme/words", true)
	install("outside the expression", reader, "npm-vault", "@acme/tools", false)
	if w := galleryRequest(p.s, reader, "GET", "/api/v1/search?q=words", nil); w.Code != 200 || strings.Contains(w.Body.String(), "npm-vault") {
		t.Fatal("an expression selector reached search", w.Code, w.Body.String())
	}
	selectors("scope-reader")
	install("after revocation", reader, "npm-vault", "@acme/words", false)
}
