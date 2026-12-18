//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// releaseFixture is a replication pair with a source and stage repository
// of one format, a one-approval stage between them and the release calls.
type releaseFixture struct {
	p                   *replicationPair
	builder, qa, reader string
	call                func(token, method, target, body string) (int, string)
	release             func(name, version string, paths ...string) store.Release
	promote             func(name, version string)
}

func newReleaseFixture(t *testing.T, other, format, builds, prod string) (*releaseFixture, func()) {
	t.Helper()
	return newReleaseFixtureWith(t, other, format, builds, prod, false)
}

func newReleaseFixtureWith(t *testing.T, other, format, builds, prod string, tls bool) (*releaseFixture, func()) {
	t.Helper()
	p, done := newReplicationPairWith(t, other, tls)
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: builds, Format: format, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: prod, Format: format, Mode: "hosted", Access: "tenant"})
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	f := &releaseFixture{p: p, builder: provision(other+"-builder", "writer"), qa: provision(other+"-qa", "writer"), reader: provision(other+"-reader", "reader")}
	f.call = func(token, method, target, body string) (int, string) {
		w := mavenHTTP(t, p.s, token, method, target, body, "Idempotency-Key", other+"-"+strconv.FormatInt(time.Now().UnixNano(), 10))
		return w.Code, w.Body.String()
	}
	if code, out := f.call(p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"`+builds+`": "`+prod+`"}}`); code != 200 {
		t.Fatal("stage", code, out)
	}
	f.release = func(name, version string, paths ...string) store.Release {
		t.Helper()
		artifacts := []map[string]string{}
		for _, path := range paths {
			artifacts = append(artifacts, map[string]string{"repository": builds, "path": path})
		}
		body, _ := json.Marshal(map[string]any{"name": name, "version": version, "artifacts": artifacts})
		code, out := f.call(f.builder, "POST", "/api/v1/releases", string(body))
		var created store.Release
		if code != 201 || json.Unmarshal([]byte(out), &created) != nil {
			t.Fatal("release", name, version, code, out)
		}
		return created
	}
	f.promote = func(name, version string) {
		t.Helper()
		if code, out := f.call(f.qa, "POST", "/api/v1/releases/"+name+"/"+version+"/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
			t.Fatal("approve", name, version, code, out)
		}
		if code, out := f.call(f.builder, "POST", "/api/v1/releases/"+name+"/"+version+"/promote", `{"stage": "prod"}`); code != 200 {
			t.Fatal("promote", name, version, code, out)
		}
	}
	return f, done
}

// A release of Helm charts: stock helm packages and signs two chart
// versions with a GnuPG key, and both are published with their provenance
// files to a hosted Helm repository. A release names a chart archive and
// records its provenance file as evidence. Promotion records both at the
// stage's Helm repository, whose index then lists the chart, and stock helm
// pulls it from there and verifies its provenance against the publisher's
// keyring. A later release adds the next version, which helm then pulls by
// default.
func TestReleasesPromoteHelmChartsWithProvenanceWithStockHelm(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock helm is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
	}
	f, done := newReleaseFixture(t, "helm-releases", store.HelmFormat, "charts-builds", "charts-prod")
	defer done()
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	gpgEnv := []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}
	defer func() {
		cmd := exec.Command(filepath.Join(filepath.Dir(gpg), "gpgconf"), "--kill", "gpg-agent")
		cmd.Env = gpgEnv
		_ = cmd.Run()
		os.RemoveAll(home)
	}()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	runGPG := func(output string, args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(gpg, append([]string{"--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = gpgEnv, &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("gpg", args, err, stderr.String())
		}
		if output != "" {
			if err := os.WriteFile(output, out.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const identity = "Chart Publisher <chart@example.invalid>"
	runGPG("", "--quick-gen-key", identity, "rsa3072", "sign", "1d")
	secret, public := filepath.Join(private, "secret.gpg"), filepath.Join(private, "public.gpg")
	runGPG(secret, "--export-secret-keys", identity)
	runGPG(public, "--export", identity)
	runHelm := func(stdin string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(helm, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(helm), "HOME=" + private, "HELM_CONFIG_HOME=" + filepath.Join(private, "config"),
			"HELM_CACHE_HOME=" + filepath.Join(private, "cache"), "HELM_DATA_HOME=" + filepath.Join(private, "data"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader(stdin)
		err := cmd.Run()
		return out.String(), err
	}
	mustHelm := func(args ...string) string {
		t.Helper()
		out, err := runHelm("", args...)
		if err != nil {
			t.Fatal("helm", args, err, out)
		}
		return out
	}
	t.Logf("stock helm %s", strings.TrimSpace(mustHelm("version", "--short")))
	for _, version := range []string{"1.0.0", "1.1.0"} {
		dir := filepath.Join(private, "src", version, "web")
		for file, body := range map[string]string{
			"Chart.yaml":               "apiVersion: v2\nname: web\nversion: " + version + "\ndescription: released web\ntype: application\n",
			"values.yaml":              "replicas: 1\n",
			"templates/configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\ndata:\n  version: " + version + "\n",
		} {
			path := filepath.Join(dir, file)
			if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("chart source", path)
			}
		}
		mustHelm("package", dir, "--destination", filepath.Dir(dir), "--sign", "--key", "Chart Publisher", "--keyring", secret)
		archive := filepath.Join(filepath.Dir(dir), "web-"+version+".tgz")
		// The provenance file follows its archive.
		for _, path := range []string{archive, archive + ".prov"} {
			media := "application/gzip"
			if strings.HasSuffix(path, ".prov") {
				media = "application/octet-stream"
			}
			w := nugetHTTP(t, f.p.s, f.builder, "PUT", "/helm/charts-builds/charts/"+filepath.Base(path), mustRead(t, path), media)
			if w.Code != 201 {
				t.Fatal("publish", path, w.Code, w.Body.String())
			}
		}
	}
	if out, err := runHelm(f.reader, "repo", "add", "prod", f.p.base+"/helm/charts-prod", "--username", "token", "--password-stdin"); err != nil {
		t.Fatal("helm repo add", err, out)
	}
	pulls := 0
	pull := func(args ...string) (string, string, error) {
		t.Helper()
		pulls++
		destination := filepath.Join(private, "pulled", strconv.Itoa(pulls))
		if err := os.MkdirAll(destination, 0700); err != nil {
			t.Fatal(err)
		}
		if out, err := runHelm("", "repo", "update", "prod"); err != nil {
			t.Fatal("helm repo update", err, out)
		}
		out, err := runHelm("", append([]string{"pull", "prod/web", "--destination", destination, "--verify", "--keyring", public}, args...)...)
		entries, _ := os.ReadDir(destination)
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return strings.Join(names, ","), out, err
	}
	if _, out, err := pull("--version", "1.0.0"); err == nil {
		t.Fatal("pulled from the stage before promotion", out)
	}

	created := f.release("web", "1.0.0", "charts/web-1.0.0.tgz")
	if len(created.Manifest) != 2 || created.Manifest[1].Path != "charts/web-1.0.0.tgz.prov" || created.Manifest[1].EvidenceFor != "charts/web-1.0.0.tgz" {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("web", "1.0.0")
	if files, out, err := pull("--version", "1.0.0"); err != nil || files != "web-1.0.0.tgz,web-1.0.0.tgz.prov" || !strings.Contains(out, "Signed by: Chart Publisher") {
		t.Fatal("helm pull --verify of the promoted chart", files, err, out)
	}
	f.release("web", "1.1.0", "charts/web-1.1.0.tgz")
	f.promote("web", "1.1.0")
	if files, out, err := pull(); err != nil || files != "web-1.1.0.tgz,web-1.1.0.tgz.prov" || !strings.Contains(out, "Signed by: Chart Publisher") {
		t.Fatal("helm pull --verify of the newest promoted chart", files, err, out)
	}
	if code, out := f.call(f.reader, "GET", "/api/v1/releases/web/stages/prod", ""); code != 200 || !strings.Contains(out, `"version":"1.1.0"`) || !strings.Contains(out, `"state":"verified"`) {
		t.Fatal("current release", code, out)
	}
}

// A release of gems: stock gem builds and pushes two versions of a gem to
// a hosted RubyGems repository. Promoting a release records the gem with
// its validated specification at the stage's RubyGems repository, whose
// index then lists it, and stock gem installs it from there and Ruby loads
// it. A later release adds the next version, which gem then installs.
func TestReleasesPromoteRubyGemsWithStockGem(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	ruby, err := exec.LookPath("ruby")
	if err != nil {
		t.Fatal("stock ruby is required; integration never silently skips", err)
	}
	f, done := newReleaseFixture(t, "gem-releases", store.RubyGemsFormat, "gems-builds", "gems-prod")
	defer done()
	private := t.TempDir()
	runs := 0
	run := func(token, dir, tool string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if os.MkdirAll(filepath.Join(home, ".gem"), 0700) != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0700) != nil ||
			os.WriteFile(filepath.Join(home, ".gem", "credentials"), []byte("---\n:rubygems_api_key: "+token+"\n"), 0600) != nil {
			t.Fatal("gem home")
		}
		gems := filepath.Join(private, "gems", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(tool, args...)
		cmd.Env = []string{"PATH=" + filepath.Dir(ruby) + ":" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + filepath.Join(private, "tmp"),
			"LANG=C.UTF-8", "NO_PROXY=*", "no_proxy=*", "GEM_HOME=" + gems, "GEM_PATH=" + gems}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		if err == nil && tool == gemTool && args[0] == "install" {
			// Ruby loads the installed gem from the same GEM_HOME.
			var said bytes.Buffer
			load := exec.Command(ruby, "-e", `require "release_words"; print ReleaseWords::VERSION`)
			load.Env, load.Dir, load.Stdout, load.Stderr = cmd.Env, dir, &said, &said
			if err := load.Run(); err != nil {
				return out.String() + said.String(), err
			}
			return said.String(), nil
		}
		return out.String(), err
	}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		dir := filepath.Join(private, "src", version)
		for file, body := range map[string]string{
			"lib/release_words.rb": "module ReleaseWords\n  VERSION = \"" + version + "\"\nend\n",
			"release_words.gemspec": `Gem::Specification.new do |s|
  s.name = "release_words"; s.version = "` + version + `"; s.summary = "Released words"; s.authors = ["cratectl"]
  s.files = ["lib/release_words.rb"]; s.license = "MIT"; s.required_ruby_version = ">= 2.3"
end
`,
		} {
			path := filepath.Join(dir, file)
			if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("gem source", path)
			}
		}
		if out, err := run(f.builder, dir, gemTool, "build", "release_words.gemspec"); err != nil {
			t.Fatal("gem build", version, err, out)
		}
		if out, err := run(f.builder, dir, gemTool, "push", "release_words-"+version+".gem", "--host", f.p.base+"/rubygems/gems-builds"); err != nil {
			t.Fatal("gem push", version, err, out)
		}
	}
	source := func() string {
		u, err := url.Parse(f.p.base + "/rubygems/gems-prod/")
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("reader", f.reader)
		return u.String()
	}
	install := func() (string, error) {
		return run(f.reader, private, gemTool, "install", "release_words", "--remote", "--clear-sources", "--source", source(), "--no-document")
	}
	if out, err := install(); err == nil {
		t.Fatal("installed from the stage before promotion", out)
	}
	created := f.release("words", "1.0.0", "gems/release_words-1.0.0.gem")
	if len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("words", "1.0.0")
	if said, err := install(); err != nil || said != "1.0.0" {
		t.Fatal("gem install after promoting 1.0.0", err, said)
	}
	f.release("words", "1.1.0", "gems/release_words-1.1.0.gem")
	f.promote("words", "1.1.0")
	if said, err := install(); err != nil || said != "1.1.0" {
		t.Fatal("gem install after promoting 1.1.0", err, said)
	}
}

// A release of Composer packages: two versions of a library are published
// to a hosted Composer repository. Promoting a release records the
// distribution with its validated package metadata at the stage's Composer
// repository, and stock composer resolves and installs it from there over
// TLS. A later release adds the next version, which composer then resolves.
func TestReleasesPromoteComposerPackagesWithStockComposer(t *testing.T) {
	composerCLI, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	f, done := newReleaseFixtureWith(t, "composer-releases", "composer", "php-builds", "php-prod", true)
	defer done()
	for _, version := range []string{"1.0.0", "1.1.0"} {
		archive := composerArchive(t, "cratectl/released", version, "", "Released "+version+".\n")
		if w := nugetHTTP(t, f.p.s, f.builder, "PUT", "/composer/php-builds/dist/cratectl/released/"+version+".zip", archive, "application/zip"); w.Code != 201 {
			t.Fatal("publish", version, w.Code, w.Body.String())
		}
	}
	private := t.TempDir()
	home := filepath.Join(private, "composer-home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	auth, err := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(f.p.base, "https://"): map[string]string{"username": "token", "password": f.reader}}})
	if err != nil {
		t.Fatal(err)
	}
	installs := 0
	install := func() (string, error) {
		t.Helper()
		installs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(installs))
		project, _ := json.Marshal(map[string]any{"name": "cratectl/release-consumer", "require": map[string]string{"cratectl/released": "^1.0"},
			"repositories": []any{map[string]string{"type": "composer", "url": f.p.base + "/composer/php-prod/"}, map[string]bool{"packagist.org": false}},
			"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
		if err := os.MkdirAll(dir, 0700); err != nil || os.WriteFile(filepath.Join(dir, "composer.json"), project, 0600) != nil {
			t.Fatal("consumer", err)
		}
		var out bytes.Buffer
		cmd := exec.Command(php, composerCLI, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(php) + ":/usr/bin:/bin", "HOME=" + private, "COMPOSER_HOME=" + home, "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"),
			"COMPOSER_CAFILE=" + f.p.caFile, "COMPOSER_AUTH=" + string(auth), "COMPOSER_NO_INTERACTION=1", "NO_PROXY=*", "no_proxy=*"}
		if err := cmd.Run(); err != nil {
			return out.String(), err
		}
		got, err := os.ReadFile(filepath.Join(dir, "vendor", "cratectl", "released", "src", "owned.txt"))
		return string(got), err
	}
	if out, err := install(); err == nil {
		t.Fatal("installed from the stage before promotion", out)
	}
	if created := f.release("lib", "1.0.0", "dist/cratectl/released/1.0.0.zip"); len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("lib", "1.0.0")
	if got, err := install(); err != nil || got != "Released 1.0.0.\n" {
		t.Fatal("composer after promoting 1.0.0", err, got)
	}
	f.release("lib", "1.1.0", "dist/cratectl/released/1.1.0.zip")
	f.promote("lib", "1.1.0")
	if got, err := install(); err != nil || got != "Released 1.1.0.\n" {
		t.Fatal("composer after promoting 1.1.0", err, got)
	}
}

// A release of conda packages: an application and the dependency it needs
// are published to a hosted conda channel. Promoting a release that names
// both records them with their validated package records at the stage's
// channel, whose repodata then lists them, and the pinned stock micromamba
// finds the dependency there and downloads the application's whole
// dependency graph with exact bytes.
func TestReleasesPromoteCondaPackagesWithStockMicromamba(t *testing.T) {
	client := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if client == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	f, done := newReleaseFixture(t, "conda-releases", "conda", "conda-builds", "conda-prod")
	defer done()
	const app = "noarch/cratectl-conda-archive-1.2.0-hfixture_1.tar.bz2"
	const dependency = "linux-64/cratectl-conda-dependency-1.0.0-hfixture_0.tar.bz2"
	archives := map[string][]byte{app: mustRead(t, "../conda/testdata/cratectl-conda-valid.tar.bz2"),
		dependency: mustRead(t, "../conda/testdata/cratectl-conda-linux-dependency.tar.bz2")}
	for _, path := range []string{dependency, app} {
		if w := nugetHTTP(t, f.p.s, f.builder, "PUT", "/conda/conda-builds/"+path, archives[path], ""); w.Code != 201 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}
	appCoordinate, ok1 := conda.ParsePath(app)
	coordinate, ok2 := conda.ParsePath(dependency)
	if !ok1 || !ok2 {
		t.Fatal("fixture coordinates")
	}
	if w := nugetHTTP(t, f.p.s, f.reader, "GET", "/conda/conda-prod/linux-64/repodata.json", nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), coordinate.FileName()) {
		t.Fatal("the stage channel listed the dependency before promotion", w.Code)
	}
	if created := f.release("tools", "1.2.0", app, dependency); len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("tools", "1.2.0")
	stockCondaProxySearch(t, client, f.reader, f.p.base+"/conda/conda-prod/", coordinate, crypt.Digest(archives[dependency]), appCoordinate,
		map[string]string{coordinate.FileName(): crypt.Digest(archives[dependency]), appCoordinate.FileName(): crypt.Digest(archives[app])}, make(chan string))
}
