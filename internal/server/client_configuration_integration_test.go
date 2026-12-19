//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// linuxClientImage runs Linux clients whose trust or toolchain the host
// lacks: Ubuntu 24.04, pinned by its multi-architecture index.
const linuxClientImage = "docker.io/library/ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"

// linuxClientReady makes the pinned image available, pulling it once.
func linuxClientReady(t *testing.T, docker string) {
	t.Helper()
	if out, err := exec.Command(docker, "images", "-q", linuxClientImage).Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		return
	}
	if out, err := exec.Command(docker, "pull", linuxClientImage).CombinedOutput(); err != nil {
		t.Fatal("pull the pinned Linux client image", err, string(out))
	}
}

// The browser half of the client-configuration journey: stock Chromium, as
// an administrator, copies each repository's client configuration template
// from the console.
const clientTemplatesBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [base, admin, ...names] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {templates: {}, errors: []};
try {
  const page = await (await browser.newContext({ignoreHTTPSErrors: true})).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  const list = page.getByRole('region', {name: 'Repository list'});
  await list.waitFor();
  for (const name of names) {
    await list.getByRole('row').filter({has: page.getByRole('link', {name, exact: true})}).getByRole('button', {name: 'Client setup', exact: true}).click();
    const dialog = page.getByRole('dialog');
    out.templates[name] = await dialog.getByRole('region', {name: 'Repository client configuration'}).textContent();
    await dialog.getByRole('button', {name: 'Close dialog'}).click();
  }
  out.page = await page.content();
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// Each hosted repository's client configuration template, copied from the
// console in stock Chromium, works with its stock client as written once
// its placeholders are filled in: private paths, credentials and package
// coordinates. Over HTTPS with the operator's CA, a writer publishes and a
// reader consumes through npm, twine and pip, oras, and curl and Helm. The
// templates hold placeholders, never the console's credential.
func TestClientConfigurationTemplatesWorkWithStockClients(t *testing.T) {
	root, _ := filepath.Abs("../..")
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("stock Helm is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("stock oras is required at", oras, err)
	}
	twine, err := exec.LookPath("twine")
	if err != nil {
		twine = filepath.Join(root, ".cache/cratectl-clients-venv/bin/twine")
		if _, err := os.Stat(twine); err != nil {
			t.Fatal("stock twine is required; integration never silently skips", err)
		}
	}
	python := filepath.Join(filepath.Dir(twine), "python3")
	p, done := newReplicationPairWith(t, "client-config-other", true)
	defer done()
	// Templates name the installation's public address.
	p.s.PublicURL = p.base
	repos := map[string]string{"web-libs": "npm", "py-libs": "pypi", "images": "oci", "charts": "helm-http"}
	for name, format := range repos {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant"})
	}
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(private, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, "web-libs", "py-libs", "images", "charts"), &copied); err != nil {
		t.Fatal(err)
	}
	if len(copied.Templates) != 4 || len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) {
		t.Fatal("copied templates", copied.Templates, copied.Errors)
	}
	for name, template := range copied.Templates {
		if strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
			t.Fatal("a template carried a credential", name)
		}
		t.Logf("%s template:\n%s", name, template)
	}
	host := strings.TrimPrefix(p.base, "https://")
	hostname, _, _ := strings.Cut(host, ":")
	// sh runs a template, as filled in, in its own directory.
	sh := func(label, dir, script string, env ...string) string {
		t.Helper()
		os.MkdirAll(dir, 0700)
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", file(label+".sh", script))
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"HOME=" + private, "NO_PROXY=*", "no_proxy=*"}, env...)
		if err := cmd.Run(); err != nil {
			t.Fatal(label, err, out.String(), script)
		}
		return out.String()
	}
	fill := func(template string, pairs ...string) string {
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(template, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], template)
			}
			template = strings.ReplaceAll(template, pairs[n], pairs[n+1])
		}
		return template
	}
	readerToken, writerToken := file("reader.token", reader), file("writer.token", p.sourceOwner)

	// npm: the template is the npmrc; the credential comes from the
	// environment it names.
	npmrc := file("npmrc", fill(copied.Templates["web-libs"], "/private/path/ca.crt", p.caFile))
	npmEnv := []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "NPM_CONFIG_USERCONFIG=" + npmrc, "npm_config_cache=" + filepath.Join(private, "npm-cache"),
		"npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false"}
	file("npm-pkg/package.json", `{"name": "template-pkg", "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "client template fixture"}`)
	file("npm-pkg/index.js", "module.exports = 'template';\n")
	sh("npm-publish", filepath.Join(private, "npm-pkg"), "npm publish --ignore-scripts\n", append(npmEnv, "CRATECTL_TOKEN="+p.sourceOwner)...)
	file("npm-app/package.json", `{"name": "template-app", "version": "1.0.0", "private": true}`)
	sh("npm-install", filepath.Join(private, "npm-app"), "npm install --ignore-scripts template-pkg@1.0.0\n", append(npmEnv, "CRATECTL_TOKEN="+reader)...)
	if got, err := os.ReadFile(filepath.Join(private, "npm-app/node_modules/template-pkg/index.js")); err != nil || string(got) != "module.exports = 'template';\n" {
		t.Fatal("npm install through the template", err, string(got))
	}

	// PyPI: twine uploads with a writer's credential, then pip installs
	// into a fresh environment through a reader's netrc.
	wheel, raw := pythonWheel(t, "templatewheel", "1.0", "", "VALUE = 'template'\n")
	file("dist/"+wheel, string(raw))
	netrc := file("tenant.netrc", "machine "+hostname+" login token password "+reader+"\n")
	pip, twineUpload, ok := strings.Cut(copied.Templates["py-libs"], "\n\n# twine:")
	if !ok {
		t.Fatal("the PyPI template lost its twine section", copied.Templates["py-libs"])
	}
	venv := filepath.Join(private, "venv")
	if out, err := exec.Command(python, "-m", "venv", venv).CombinedOutput(); err != nil {
		t.Fatal("venv", err, string(out))
	}
	pyEnv := []string{"PATH=" + filepath.Join(venv, "bin") + ":" + filepath.Dir(twine) + ":/usr/bin:/bin", "PIP_DISABLE_PIP_VERSION_CHECK=1", "TWINE_NON_INTERACTIVE=1"}
	sh("twine-upload", private, fill("# twine:"+twineUpload, "/private/path/ca.crt", p.caFile), append(pyEnv, "TWINE_USERNAME=token", "TWINE_PASSWORD="+p.sourceOwner)...)
	sh("pip-install", private, fill(pip, "/private/path/tenant.netrc", netrc, "/private/path/ca.crt", p.caFile, "PACKAGE", "templatewheel"), pyEnv...)
	if out, err := exec.Command(filepath.Join(venv, "bin/python"), "-c", "import templatewheel; print(templatewheel.VALUE)").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "template" {
		t.Fatal("pip install through the template", err, string(out))
	}

	// OCI: a writer pushes with oras; the template logs in with a reader's
	// token and pulls.
	orasEnv := []string{"PATH=" + filepath.Dir(oras) + ":/usr/bin:/bin"}
	file("oci/payload.txt", "template image layer\n")
	sh("oras-push", filepath.Join(private, "oci"), "oras login "+host+" --ca-file "+p.caFile+" --registry-config "+filepath.Join(private, "writer-registry.json")+" --username token --password-stdin < "+writerToken+"\n"+
		"oras push "+host+"/images/app:1.0 payload.txt --ca-file "+p.caFile+" --registry-config "+filepath.Join(private, "writer-registry.json")+"\n", orasEnv...)
	sh("oras-pull", filepath.Join(private, "oci-pull"), fill(copied.Templates["images"], "/private/path/ca.crt", p.caFile, "/private/path/registry.json", filepath.Join(private, "reader-registry.json"),
		"/private/path/tenant.token", readerToken, "IMAGE:TAG", "app:1.0"), orasEnv...)
	if got, err := os.ReadFile(filepath.Join(private, "oci-pull/payload.txt")); err != nil || string(got) != "template image layer\n" {
		t.Fatal("oras pull through the template", err, string(got))
	}

	// Helm: the template's curl publishes a packaged chart with a writer's
	// curl config; its helm commands add, search and pull with a reader's.
	helmEnv := []string{"PATH=" + filepath.Dir(helm) + ":" + filepath.Dir(curl) + ":/usr/bin:/bin", "HELM_CONFIG_HOME=" + filepath.Join(private, "helm-config"),
		"HELM_CACHE_HOME=" + filepath.Join(private, "helm-cache"), "HELM_DATA_HOME=" + filepath.Join(private, "helm-data")}
	file("chart-src/template-chart/Chart.yaml", "apiVersion: v2\nname: template-chart\nversion: 0.1.0\ndescription: client template fixture\n")
	file("chart-src/template-chart/values.yaml", "replicas: 1\n")
	sh("helm-package", filepath.Join(private, "chart-src"), "helm package template-chart\n", helmEnv...)
	writerCurl := file("writer.curl.conf", "header = \"Authorization: Bearer "+p.sourceOwner+"\"\nfail\nsilent\nshow-error\n")
	helmTemplate := copied.Templates["charts"]
	consume, publish, ok := strings.Cut(helmTemplate, "\n# Publish a packaged chart")
	if !ok {
		t.Fatal("the Helm template lost its publication section", helmTemplate)
	}
	sh("helm-publish", filepath.Join(private, "chart-src"), fill("# Publish a packaged chart"+publish, "/private/path/writer.curl.conf", writerCurl, "/private/path/ca.crt", p.caFile,
		"CHART-VERSION.tgz", "template-chart-0.1.0.tgz"), helmEnv...)
	out := sh("helm-consume", filepath.Join(private, "chart-pull"), fill(consume, "/private/path/ca.crt", p.caFile, "/private/path/reader.token", readerToken,
		"cratectl/CHART", "cratectl/template-chart", "VERSION", "0.1.0"), helmEnv...)
	if !strings.Contains(out, "cratectl/template-chart") {
		t.Fatal("helm search through the template", out)
	}
	if _, err := os.Stat(filepath.Join(private, "chart-pull/template-chart-0.1.0.tgz")); err != nil {
		t.Fatal("helm pull through the template", err)
	}
}

// More hosted repositories' templates, copied from the console in stock
// Chromium, work with their stock clients over HTTPS with the operator's CA
// once their placeholders are filled in: hf uploads and downloads a model,
// git pushes a release tag and clones it, and ansible-galaxy publishes and
// installs a collection and a role, gem and Bundler push and install a gem,
// composer installs a library, and conan uploads and installs a package.
// The CA reaches each client through its standard environment, never an
// option the template omits.
func TestClientConfigurationTemplatesWorkWithMoreStockClients(t *testing.T) {
	root, _ := filepath.Abs("../..")
	// Python clients come from PATH, or locally from the clients' venv.
	tool := func(name string) string {
		t.Helper()
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
		path := filepath.Join(root, ".cache/cratectl-clients-venv/bin", name)
		if _, err := os.Stat(path); err != nil {
			t.Fatal("stock "+name+" is required; integration never silently skips", err)
		}
		return path
	}
	hf, galaxyCLI, conan := tool("hf"), tool("ansible-galaxy"), tool("conan")
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	bundle, err := exec.LookPath("bundle")
	if err != nil {
		t.Fatal("stock bundler is required; integration never silently skips", err)
	}
	composer, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "client-config-more", true)
	defer done()
	p.s.PublicURL = p.base
	repos := map[string]string{"models": store.HuggingFaceFormat, "sources": store.VCSFormat, "playbooks": store.AnsibleFormat, "gems": store.RubyGemsFormat, "php-libs": "composer", "cpp-libs": store.ConanFormat}
	for name, format := range repos {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant"})
	}
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(private, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, "models", "sources", "playbooks", "gems", "php-libs", "cpp-libs"), &copied); err != nil {
		t.Fatal(err)
	}
	if len(copied.Templates) != 6 || len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) {
		t.Fatal("copied templates", copied.Templates, copied.Errors)
	}
	for name, template := range copied.Templates {
		if strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
			t.Fatal("a template carried a credential", name)
		}
		t.Logf("%s template:\n%s", name, template)
	}
	host := strings.TrimPrefix(p.base, "https://")
	hostname, _, _ := strings.Cut(host, ":")
	trust := []string{"SSL_CERT_FILE=" + p.caFile, "REQUESTS_CA_BUNDLE=" + p.caFile, "GIT_SSL_CAINFO=" + p.caFile, "COMPOSER_CAFILE=" + p.caFile}
	sh := func(label, dir, script, stdin string, env ...string) string {
		t.Helper()
		os.MkdirAll(dir, 0700)
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", file(label+".sh", script))
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = dir, &out, &out, strings.NewReader(stdin)
		cmd.Env = append(append([]string{"HOME=" + filepath.Join(private, "home-"+label), "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}, trust...), env...)
		if err := cmd.Run(); err != nil {
			t.Fatal(label, err, out.String(), script)
		}
		return out.String()
	}
	fill := func(template string, pairs ...string) string {
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(template, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], template)
			}
			template = strings.ReplaceAll(template, pairs[n], pairs[n+1])
		}
		return template
	}
	section := func(template, from, to string) string {
		t.Helper()
		start := strings.Index(template, from)
		if start < 0 {
			t.Fatal("the template lost a section", from, template)
		}
		rest := template[start:]
		if to != "" {
			if end := strings.Index(rest, to); end > 0 {
				rest = rest[:end]
			}
		}
		return rest
	}

	// Hugging Face: the environment the template exports, then its upload
	// line with a writer's token and its download line with a reader's.
	hfTemplate := copied.Templates["models"]
	hfEnv := section(hfTemplate, "# huggingface_hub", "# Download")
	hfPath := "PATH=" + filepath.Dir(hf) + ":/usr/bin:/bin"
	file("hf-up/model/config.json", "{\"model_type\": \"template\"}\n")
	file("hf-up/model/weights.bin", "template weights\n")
	upload := section(hfTemplate, "hf upload", "")
	sh("hf-upload", filepath.Join(private, "hf-up"), hfEnv+fill(upload, "NAMESPACE/NAME", "demo/tiny"), "", hfPath, "HF_HOME="+filepath.Join(private, "hf-writer"), "CRATECTL_TOKEN="+p.sourceOwner)
	download := section(hfTemplate, "hf download", "\n")
	sh("hf-download", filepath.Join(private, "hf-down"), hfEnv+fill(download, "NAMESPACE/NAME", "demo/tiny")+"\n", "", hfPath, "HF_HOME="+filepath.Join(private, "hf-reader"), "CRATECTL_TOKEN="+reader)
	if got, err := os.ReadFile(filepath.Join(private, "hf-down/model/weights.bin")); err != nil || string(got) != "template weights\n" {
		t.Fatal("hf download through the template", err, string(got))
	}

	// VCS: git reads the token from the netrc the template describes; a
	// writer pushes the release tag and a reader clones it.
	vcsTemplate := copied.Templates["sources"]
	if !strings.Contains(vcsTemplate, "machine "+hostname+" login git password TOKEN") {
		t.Fatal("the VCS template names another netrc entry", vcsTemplate)
	}
	gitEnv := []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=Template", "GIT_AUTHOR_EMAIL=template@example.invalid",
		"GIT_COMMITTER_NAME=Template", "GIT_COMMITTER_EMAIL=template@example.invalid"}
	file("home-vcs-push/.netrc", "machine "+hostname+" login git password "+p.sourceOwner+"\n")
	file("home-vcs-clone/.netrc", "machine "+hostname+" login git password "+reader+"\n")
	file("vcs-work/tool.sh", "echo template release\n")
	push := section(vcsTemplate, "git push", "")
	sh("vcs-push", filepath.Join(private, "vcs-work"), "git init -q -b main\ngit add tool.sh\ngit commit -q -m 'template release'\ngit tag -a v1.0.0 -m 'template release'\n"+fill(push, "OWNER/PROJECT", "team/tool")+"\n", "", gitEnv...)
	clone := section(vcsTemplate, "git clone", "\n")
	sh("vcs-clone", filepath.Join(private, "vcs-clone"), fill(clone, "OWNER/PROJECT", "team/tool")+"\n", "", gitEnv...)
	if got, err := os.ReadFile(filepath.Join(private, "vcs-clone/tool/tool.sh")); err != nil || string(got) != "echo template release\n" {
		t.Fatal("git clone through the template", err, string(got))
	}

	// Ansible: the template's ansible.cfg with a writer's token publishes a
	// collection and its curl publishes a role; with a reader's token its
	// commands install both.
	ansibleTemplate := copied.Templates["playbooks"]
	config := section(ansibleTemplate, "[galaxy]", "\n\n# Install")
	galaxyEnv := func(token string) []string {
		cfg := file("ansible-"+token[:6]+".cfg", fill(config, "TOKEN", token)+"\n")
		return []string{"PATH=" + filepath.Dir(galaxyCLI) + ":" + filepath.Dir(curl) + ":/usr/bin:/bin", "ANSIBLE_CONFIG=" + cfg, "ANSIBLE_HOME=" + filepath.Join(private, "ansible-home-"+token[:6]),
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "ansible-tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1"}
	}
	collection := filepath.Join(private, "collection-src")
	file("collection-src/galaxy.yml", "namespace: demo\nname: words\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: template collection\n")
	file("collection-src/README.md", "# demo.words\n")
	file("collection-src/meta/runtime.yml", "requires_ansible: '>=2.15.0'\n")
	file("collection-src/files/words.txt", "template collection\n")
	sh("galaxy-build", collection, "ansible-galaxy collection build --output-path ..\n", "", galaxyEnv(p.sourceOwner)...)
	publishCollection := section(ansibleTemplate, "ansible-galaxy collection publish", "\n")
	sh("galaxy-publish", private, fill(publishCollection, "NAMESPACE-NAME-VERSION", "demo-words-1.0.0")+"\n", "", galaxyEnv(p.sourceOwner)...)
	writerHeader := file("writer.header", "Authorization: Bearer "+p.sourceOwner+"\n")
	file("role/greeter-1.0.0.tar.gz", string(ansibleRoleArchive(t, "greeter", map[string]string{"tasks/main.yml": "- debug:\n    msg: template role\n"})))
	publishRole := section(ansibleTemplate, "curl --fail", "")
	sh("role-publish", filepath.Join(private, "role"), fill(publishRole, "/private/path/writer.header", writerHeader, "NAMESPACE/NAME/VERSION", "demo/greeter/1.0.0", "NAME-VERSION", "greeter-1.0.0")+"\n", "", galaxyEnv(p.sourceOwner)...)
	installCollection := section(ansibleTemplate, "ansible-galaxy collection install", "\n")
	sh("galaxy-install", private, fill(installCollection, "NAMESPACE.NAME", "demo.words")+" -p "+filepath.Join(private, "installed")+"\n", "", galaxyEnv(reader)...)
	if got, err := os.ReadFile(filepath.Join(private, "installed/ansible_collections/demo/words/files/words.txt")); err != nil || string(got) != "template collection\n" {
		t.Fatal("collection install through the template", err, string(got))
	}
	installRole := section(ansibleTemplate, "ansible-galaxy role install", "\n")
	sh("role-install", private, fill(installRole, "NAMESPACE.NAME", "demo.greeter")+" -p "+filepath.Join(private, "roles")+"\n", "", galaxyEnv(reader)...)
	if got, err := os.ReadFile(filepath.Join(private, "roles/demo.greeter/tasks/main.yml")); err != nil || !strings.Contains(string(got), "template role") {
		t.Fatal("role install through the template", err, string(got))
	}

	// RubyGems: gem push reads a writer's token from ~/.gem/credentials
	// under the endpoint the template names; gem install takes a reader's
	// token in its source URL, and Bundler from the bundle config it sets.
	gemsTemplate := copied.Templates["gems"]
	endpoint := strings.TrimPrefix(section(gemsTemplate, "source '", "\n"), "source '")
	endpoint = strings.TrimSuffix(strings.TrimSpace(endpoint), "'")
	rubyEnv := func(label string) []string {
		home := filepath.Join(private, "home-"+label)
		return []string{"PATH=" + filepath.Dir(gemTool) + ":" + filepath.Dir(bundle) + ":/usr/bin:/bin", "GEM_HOME=" + filepath.Join(home, "gems"), "GEM_PATH=" + filepath.Join(home, "gems"),
			"BUNDLE_USER_HOME=" + filepath.Join(home, "bundle"), "BUNDLE_PATH=" + filepath.Join(home, "bundle-path"), "BUNDLE_DISABLE_SHARED_GEMS=1"}
	}
	file("gem-src/templategem.gemspec", "Gem::Specification.new do |s|\n  s.name = 'templategem'\n  s.version = '1.0.0'\n  s.summary = 'client template fixture'\n  s.authors = ['cratectl']\n  s.license = 'MIT'\n  s.files = ['lib/templategem.rb']\nend\n")
	file("gem-src/lib/templategem.rb", "module Templategem\n  VALUE = 'template gem'\nend\n")
	sh("gem-build", filepath.Join(private, "gem-src"), "gem build templategem.gemspec\n", "", rubyEnv("gem-push")...)
	file("home-gem-push/.gem/credentials", "---\n"+strings.TrimSuffix(endpoint, "/")+": "+p.sourceOwner+"\n")
	os.Chmod(filepath.Join(private, "home-gem-push/.gem/credentials"), 0600)
	gemPush := section(gemsTemplate, "gem push", "\n")
	sh("gem-push", filepath.Join(private, "gem-src"), fill(gemPush, "NAME-VERSION", "templategem-1.0.0")+"\n", "", rubyEnv("gem-push")...)
	gemInstall := section(gemsTemplate, "gem install", "\n")
	sh("gem-install", private, fill(gemInstall, "install NAME", "install templategem", "TOKEN", reader)+"\n", "", rubyEnv("gem-install")...)
	if out := sh("gem-run", private, "ruby -e \"require 'templategem'; puts Templategem::VALUE\"\n", "", rubyEnv("gem-install")...); strings.TrimSpace(out) != "template gem" {
		t.Fatal("gem install through the template", out)
	}
	readerTokenFile := file("reader.token", reader)
	bundleConfig := section(gemsTemplate, "bundle config set", "\n")
	file("bundle-app/Gemfile", section(gemsTemplate, "source '", "\n")+"\ngem 'templategem', '1.0.0'\n")
	sh("bundle-install", filepath.Join(private, "bundle-app"), fill(bundleConfig, "/private/path/reader.token", readerTokenFile)+"\nbundle install\nbundle exec ruby -e \"require 'templategem'; puts Templategem::VALUE\"\n", "", rubyEnv("bundle")...)

	// Composer: the template's repository entry joins a project's
	// composer.json and its auth.json carries a reader's token; composer
	// installs the library a writer uploaded.
	composerTemplate := copied.Templates["php-libs"]
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/composer/php-libs/dist/cratectl/template-lib/1.0.0.zip", composerArchive(t, "cratectl/template-lib", "1.0.0", "", "Template library.\n"), "application/zip"); w.Code != 201 {
		t.Fatal("publish the Composer library", w.Code, w.Body.String())
	}
	var entry, auth map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(section(composerTemplate, "{\"type\"", "\n"))), &entry); err != nil {
		t.Fatal("the Composer repository entry", err, composerTemplate)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(fill(section(composerTemplate, "{\"http-basic\"", "\n"), "READER_TOKEN", reader))), &auth); err != nil {
		t.Fatal("the Composer auth.json", err)
	}
	project, _ := json.Marshal(map[string]any{"name": "cratectl/template-app", "require": map[string]string{"cratectl/template-lib": "^1.0"},
		"repositories": []any{entry, map[string]bool{"packagist.org": false}}, "config": map[string]any{"allow-plugins": false}})
	file("composer-app/composer.json", string(project))
	authJSON, _ := json.Marshal(auth)
	file("composer-app/auth.json", string(authJSON))
	composerInstall := section(composerTemplate, "composer install", "\n")
	sh("composer-install", filepath.Join(private, "composer-app"), composerInstall+"\n", "", "PATH="+filepath.Dir(composer)+":"+filepath.Dir(php)+":/usr/bin:/bin",
		"COMPOSER_HOME="+filepath.Join(private, "composer-home"), "COMPOSER_CACHE_DIR="+filepath.Join(private, "composer-cache"), "COMPOSER_NO_INTERACTION=1")
	if got, err := os.ReadFile(filepath.Join(private, "composer-app/vendor/cratectl/template-lib/src/owned.txt")); err != nil || string(got) != "Template library.\n" {
		t.Fatal("composer install through the template", err, string(got))
	}

	// Conan: the template adds the remote and exports its credentials; a
	// writer uploads a recipe and its binary, and a reader installs them.
	conanTemplate := copied.Templates["cpp-libs"]
	conanSetup := section(conanTemplate, "conan remote add", "conan install")
	conanEnv := func(label, token string) []string {
		home := filepath.Join(private, "conan-"+label)
		file("conan-"+label+"/profiles/default", "[settings]\nos=Linux\narch=x86_64\n")
		file("conan-"+label+"/global.conf", "core:non_interactive=True\n")
		return []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "CONAN_HOME=" + home, "NO_COLOR=1", "CRATECTL_TOKEN=" + token}
	}
	file("conan-recipe/conanfile.py", "from conan import ConanFile\nfrom conan.tools.files import save\nimport os\n\nclass Template(ConanFile):\n    name = \"templatepkg\"\n    version = \"1.0\"\n\n    def package(self):\n        save(self, os.path.join(self.package_folder, \"share\", \"template.txt\"), \"template package\\n\")\n")
	conanUpload := section(conanTemplate, "conan upload", "\n")
	sh("conan-upload", filepath.Join(private, "conan-recipe"), conanSetup+"conan create .\n"+fill(conanUpload, "NAME/VERSION", "templatepkg/1.0")+"\n", "", conanEnv("writer", p.sourceOwner)...)
	conanInstall := section(conanTemplate, "conan install", "\n")
	if out := sh("conan-install", filepath.Join(private, "conan-consumer"), conanSetup+fill(conanInstall, "NAME/VERSION", "templatepkg/1.0")+"\n", "", conanEnv("reader", reader)...); !strings.Contains(out, "templatepkg/1.0") {
		t.Fatal("conan install through the template", out)
	}
}

// The Go template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: the cratectl line it names
// publishes a module with a writer's private configuration, and stock go
// downloads it through the GOPROXY, NETRC, GOAUTH and SSL_CERT_FILE the
// template exports, with a reader's token in the netrc entry the template
// names. Go on macOS trusts only the system keychain, so there stock go runs
// in a Linux container (CRATECTL_LINUX_GO names a Linux Go root for the
// Docker host's architecture); on Linux it runs on the host.
func TestClientConfigurationGoTemplateWorksWithStockGo(t *testing.T) {
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectl; integration never silently skips")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	var docker, linuxGo, goTool string
	var err error
	if runtime.GOOS == "linux" {
		if goTool, err = exec.LookPath("go"); err != nil {
			t.Fatal("stock go is required; integration never silently skips", err)
		}
	} else {
		if docker, err = exec.LookPath("docker"); err != nil {
			t.Fatal("docker is required to run stock go on Linux; integration never silently skips", err)
		}
		linuxGo = os.Getenv("CRATECTL_LINUX_GO")
		if _, err := os.Stat(filepath.Join(linuxGo, "bin", "go")); linuxGo == "" || err != nil {
			t.Fatal("CRATECTL_LINUX_GO must name a Linux Go root for the Docker host; integration never silently skips", err)
		}
	}
	p, done := newReplicationPairWith(t, "client-config-go", true)
	defer done()
	// A container reaches the installation as example.com, which the test
	// certificate names; the host reaches it at its loopback address.
	public := p.base
	if docker != "" {
		_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
		public = "https://example.com:" + port
	}
	p.s.PublicURL = public
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "go-libs", Format: "go", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(private, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, "go-libs"), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates["go-libs"]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("go-libs template:\n%s", template)
	fill := func(text string, pairs ...string) string {
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(text, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], text)
			}
			text = strings.ReplaceAll(text, pairs[n], pairs[n+1])
		}
		return text
	}
	consume, publish, ok := strings.Cut(template, "\n\n# Publish a complete ZIP")
	if !ok {
		t.Fatal("the Go template lost its publication section", template)
	}
	publish = "# Publish a complete ZIP" + publish
	// The module ZIP in Go's layout, published with the template's CLI line
	// and a writer's private configuration.
	var archive bytes.Buffer
	zipped := zip.NewWriter(&archive)
	for name, body := range map[string]string{"go.mod": "module example.test/tmpl\n\ngo 1.22\n", "tmpl.go": "package tmpl\n\n// Value is the template module's payload.\nconst Value = \"template module\"\n"} {
		w, err := zipped.Create("example.test/tmpl@v1.0.0/" + name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	moduleZip := file("tmpl.zip", archive.String())
	writerToken := file("writer.token", p.sourceOwner)
	writer, _ := json.Marshal(map[string]any{"version": 1, "url": p.base, "token_file": writerToken, "ca_file": p.caFile})
	writerConfig := file("writer.json", string(writer))
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", fill(publish, "/private/path/writer.json", writerConfig, "ESCAPED_MODULE", "example.test/tmpl",
		"VERSION.zip", "v1.0.0.zip", "MODULE.zip", moduleZip, "COMMIT_TIME_RFC3339", "2026-01-01T00:00:00Z"))
	cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(cli) + ":/usr/bin:/bin", "HOME=" + private}
	if err := cmd.Run(); err != nil || !strings.Contains(out.String(), "v1.0.0") {
		t.Fatal("publish with the template's CLI line", err, out.String())
	}
	// The netrc holds the entry the template names, with a reader's token.
	machine := strings.TrimSpace(strings.TrimSuffix(strings.SplitN(strings.SplitN(consume, "machine ", 2)[1], ",", 2)[0], ","))
	paths := map[string]string{"netrc": filepath.Join(private, "tenant.netrc"), "ca": filepath.Join(private, "ca.crt"), "gopath": filepath.Join(private, "gopath")}
	if docker != "" {
		paths = map[string]string{"netrc": "/work/tenant.netrc", "ca": "/work/ca.crt", "gopath": "/work/gopath"}
	}
	file("tenant.netrc", "machine "+machine+" login token password "+reader+"\n")
	file("ca.crt", string(mustRead(t, p.caFile)))
	script := fill(consume, "/private/path/tenant.netrc", paths["netrc"], "/private/path/ca.crt", paths["ca"],
		"YOUR_PRIVATE_MODULE_PREFIX", "example.test", "MODULE@VERSION", "example.test/tmpl@v1.0.0") + "\n"
	out.Reset()
	if docker != "" {
		linuxClientReady(t, docker)
		cmd = exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-go-template", "--add-host", "example.com:host-gateway",
			"-v", linuxGo+":/usr/local/go:ro", "-v", private+":/work", "-w", "/work",
			"-e", "PATH=/usr/local/go/bin:/usr/bin:/bin", "-e", "HOME=/work/home", "-e", "GOPATH="+paths["gopath"], "-e", "GOTOOLCHAIN=local",
			linuxClientImage, "sh", "-eu", "-c", script)
	} else {
		cmd = exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Dir = private
		cmd.Env = []string{"PATH=" + filepath.Dir(goTool) + ":/usr/bin:/bin", "HOME=" + filepath.Join(private, "home"), "GOPATH=" + paths["gopath"], "GOTOOLCHAIN=local"}
		// Go leaves its module cache read-only. Remove it as go does before
		// the temporary directory is removed.
		environment := cmd.Env
		t.Cleanup(func() {
			clean := exec.Command(goTool, "clean", "-modcache")
			clean.Dir, clean.Env = private, environment
			if output, err := clean.CombinedOutput(); err != nil {
				t.Error("go clean -modcache", err, string(output))
			}
		})
	}
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatal("go mod download through the template", err, out.String())
	}
	if got, err := os.ReadFile(filepath.Join(private, "gopath/pkg/mod/example.test/tmpl@v1.0.0/tmpl.go")); err != nil || !strings.Contains(string(got), "template module") {
		t.Fatal("the downloaded module", err, string(got))
	}
}

// The Pub template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: dart registers the token
// variable the template names, a writer publishes with the template's dart
// pub publish, and a reader resolves an application through the
// PUB_HOSTED_URL it exports. Dart trusts only the system's roots, never a
// CA named in the environment, so stock dart runs in a Linux container whose
// system bundle holds the operator's CA, as trusting it on Linux means; the
// SDK is the host's on Linux and CRATECTL_LINUX_DART elsewhere, for the
// Docker host's architecture.
func TestClientConfigurationPubTemplateWorksWithStockDart(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("docker is required to run stock dart on Linux; integration never silently skips", err)
	}
	linuxDart := os.Getenv("CRATECTL_LINUX_DART")
	if runtime.GOOS == "linux" {
		dart, err := exec.LookPath("dart")
		if err != nil {
			t.Fatal("stock dart is required; integration never silently skips", err)
		}
		if resolved, err := filepath.EvalSymlinks(dart); err == nil {
			linuxDart = filepath.Dir(filepath.Dir(resolved))
		}
	}
	if _, err := os.Stat(filepath.Join(linuxDart, "bin", "dart")); linuxDart == "" || err != nil {
		t.Fatal("a Linux Dart SDK for the Docker host is required (CRATECTL_LINUX_DART off Linux); integration never silently skips", err)
	}
	linuxClientReady(t, docker)
	p, done := newReplicationPairWith(t, "client-config-pub", true)
	defer done()
	_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
	p.s.PublicURL = "https://example.com:" + port
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "dart-libs", Format: store.PubFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	private := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(private, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, "dart-libs"), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates["dart-libs"]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("dart-libs template:\n%s", template)
	line := func(prefix string) string {
		t.Helper()
		for _, l := range strings.Split(template, "\n") {
			if strings.HasPrefix(l, prefix) {
				return l
			}
		}
		t.Fatal("the Pub template has no line", prefix, template)
		return ""
	}
	tokenAdd, hosted, publish, get := line("dart pub token add"), line("export PUB_HOSTED_URL="), line("dart pub publish"), line("dart pub get")
	url := strings.Trim(strings.TrimPrefix(hosted, "export PUB_HOSTED_URL="), "'")
	file("ca.crt", string(mustRead(t, p.caFile)))
	file("pkg/pubspec.yaml", "name: templatepub\nversion: 1.0.0\ndescription: A cratectl client template fixture for Pub publication.\nrepository: https://example.test/templatepub\npublish_to: "+url+"\nenvironment:\n  sdk: ^3.0.0\n")
	file("pkg/lib/templatepub.dart", "/// The value.\nString value() => 'template pub';\n")
	file("pkg/LICENSE", "Owned test fixture; no rights are granted.\n")
	file("pkg/README.md", "# templatepub\n")
	file("pkg/CHANGELOG.md", "## 1.0.0\n")
	file("app/pubspec.yaml", "name: templateapp\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  templatepub: ^1.0.0\n")
	file("app/bin/templateapp.dart", "import 'package:templatepub/templatepub.dart';\n\nvoid main() => print(value());\n")
	// The container runs as root to write its trust store; on exit it hands
	// what it wrote back to the test's user, who removes it afterwards.
	handBack := "trap 'chown -R " + strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) + " /work 2>/dev/null || true' EXIT\n"
	run := func(label, dir, script, stdin, token string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(docker, "run", "--rm", "-i", "--pull", "never", "--name", "cratectl-pub-template-"+label, "--add-host", "example.com:host-gateway",
			"-v", linuxDart+":/usr/lib/dart:ro", "-v", private+":/work", "-w", "/work/"+dir,
			"-e", "PATH=/usr/lib/dart/bin:/usr/bin:/bin", "-e", "HOME=/work/home", "-e", "PUB_CACHE=/work/pub-cache-"+label,
			"-e", "CRATECTL_PUB_TOKEN="+token, "-e", "DART_SUPPRESS_ANALYTICS=true", "-e", "CI=true",
			linuxClientImage, "sh", "-eu", "-c", handBack+"mkdir -p /etc/ssl/certs && cp /work/ca.crt /etc/ssl/certs/ca-certificates.crt\n"+script)
		cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &out, strings.NewReader(stdin)
		if err := cmd.Run(); err != nil {
			t.Fatal(label, err, out.String(), script)
		}
		return out.String()
	}
	// A writer publishes, confirming as dart asks; a reader resolves and runs.
	if out := run("publish", "pkg", tokenAdd+"\n"+publish+"\n", "y\n", p.sourceOwner); !strings.Contains(out, "Successfully uploaded") && !strings.Contains(out, "Published") {
		t.Fatal("dart pub publish through the template", out)
	}
	if out := run("get", "app", tokenAdd+"\n"+hosted+"\n"+get+"\ndart run bin/templateapp.dart\n", "", reader); !strings.Contains(out, "template pub") {
		t.Fatal("dart pub get through the template", out)
	}
}

// The Conda template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, stock micromamba
// stores a reader's token for the channel the template names and downloads
// a published package through it, verifying the server with the CA the
// template passes to --ssl-verify.
func TestClientConfigurationCondaTemplateWorksWithStockMicromamba(t *testing.T) {
	micromamba := os.Getenv("CRATECTL_CONDA_MICROMAMBA")
	if micromamba == "" {
		t.Fatal("CRATECTL_CONDA_MICROMAMBA must name the pinned stock micromamba; integration never silently skips")
	}
	p, done := newReplicationPairWith(t, "conda-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "conda-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "conda", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	path, archive := condaModernFixture(t, "noarch", "cratectl-template", "1.0.0", "h0_0", 0, "template package\n")
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/conda/"+repo+"/"+path, archive, "application/octet-stream"); w.Code != 201 {
		t.Fatal("publish the Conda package", w.Code, w.Body.String())
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	private := t.TempDir()
	token := filepath.Join(private, "reader.token")
	if err := os.WriteFile(token, []byte(reader), 0600); err != nil {
		t.Fatal(err)
	}
	for _, placeholder := range []string{"/private/path/reader.token", "/private/path/ca.crt", "PACKAGE"} {
		if !strings.Contains(template, placeholder) {
			t.Fatal("the Conda template has no placeholder", placeholder, template)
		}
	}
	script := strings.NewReplacer("/private/path/reader.token", token, "/private/path/ca.crt", p.caFile, "PACKAGE", "cratectl-template").Replace(template)
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", script)
	cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Stdin = private, &out, &out, strings.NewReader("y\n")
	cmd.Env = []string{"PATH=" + filepath.Dir(micromamba) + ":/usr/bin:/bin", "HOME=" + private, "MAMBA_ROOT_PREFIX=" + filepath.Join(private, "root"),
		"XDG_CONFIG_HOME=" + filepath.Join(private, "config"), "XDG_CACHE_HOME=" + filepath.Join(private, "cache"), "LC_ALL=C"}
	if err := cmd.Run(); err != nil {
		t.Fatal("micromamba through the template", err, out.String())
	}
	// micromamba keeps the download in its package cache.
	cached := ""
	filepath.WalkDir(private, func(name string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && filepath.Base(name) == filepath.Base(path) && bytes.Equal(mustRead(t, name), archive) {
			cached = name
		}
		return nil
	})
	if cached == "" {
		t.Fatal("micromamba did not download the published package", out.String())
	}
	t.Log("downloaded", strings.TrimPrefix(cached, private))
}

// The Git LFS template, copied from the console in stock Chromium, works as
// written: over HTTPS with the operator's CA, a writer commits the
// .lfsconfig the template writes and pushes a tracked file to its own Git
// remote, git-lfs uploading the object to cratectl with a writer's token
// from Git's credential helper; a reader's clone of that remote fetches the
// object from cratectl with a reader's token the same way.
func TestClientConfigurationGitLFSTemplateWorksWithStockGitLFS(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "lfs-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "lfs-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	private := t.TempDir()
	run := func(label, dir, token, script string) string {
		t.Helper()
		home := filepath.Join(private, "home-"+label)
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		// Git's credential helper holds the token for the installation.
		if err := os.WriteFile(filepath.Join(home, ".git-credentials"), []byte(strings.Replace(p.base, "https://", "https://token:"+token+"@", 1)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[credential]\n\thelper = store\n[user]\n\tname = Template\n\temail = template@example.invalid\n[init]\n\tdefaultBranch = main\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_SSL_CAINFO=" + p.caFile}
		if err := cmd.Run(); err != nil {
			t.Fatal(label, err, out.String(), script)
		}
		return out.String()
	}
	origin := filepath.Join(private, "origin.git")
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	run("setup", private, p.sourceOwner, "git init -q --bare "+origin+"\ngit -C work init -q\ngit -C work lfs install --local >/dev/null\ngit -C work remote add origin "+origin+"\n")
	if err := os.WriteFile(filepath.Join(work, "model.bin"), []byte("template large object\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The template's lines, then committing the tracked file it names.
	script := strings.Replace(template, "git push origin main", "git add .gitattributes model.bin\ngit commit -q -m 'template object'\ngit push -q origin main", 1)
	run("push", work, p.sourceOwner, script)
	// The reader has installed Git LFS's filters once, as every user does.
	clone := run("clone", private, reader, "git lfs install --skip-repo >/dev/null\ngit clone -q "+origin+" clone && cat clone/model.bin")
	if !strings.Contains(clone, "template large object") {
		t.Fatal("the reader's clone did not fetch the object from cratectl", clone)
	}
	if strings.Contains(mustReadString(t, filepath.Join(origin, "objects")), "template large object") {
		t.Fatal("the object went to the Git remote rather than cratectl")
	}
}

// mustReadString lists a directory tree's file contents, for checks that a
// value is absent from it.
func mustReadString(t *testing.T, root string) string {
	t.Helper()
	var all strings.Builder
	filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			data, _ := os.ReadFile(name)
			all.Write(data)
		}
		return nil
	})
	return all.String()
}

// The Terraform template, copied from the console in stock Chromium, works
// as written once its placeholders are filled: over HTTPS, the template's
// curl lines publish a module and a signed provider release with a writer's
// token file, and stock OpenTofu, given the template's credentials block
// with a reader's token, discovers the registry at the template's host and
// installs both with the template's tofu init. Only on Linux does a Go
// program trust a test CA, so elsewhere OpenTofu runs in a Linux container
// that reaches the installation as example.com, which the test certificate
// names; the host's curl reaches it at its loopback address through the
// resolve line of its own .curlrc.
func TestClientConfigurationTerraformTemplateWorksWithStockOpenTofu(t *testing.T) {
	var tofu, docker string
	for _, client := range linuxIaCClients(t) {
		if client.name == "tofu" {
			tofu = client.path
		}
	}
	if tofu == "" {
		t.Fatal("stock OpenTofu is required; integration never silently skips")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	if runtime.GOOS != "linux" {
		if docker, err = exec.LookPath("docker"); err != nil {
			t.Fatal("docker is required to run stock OpenTofu on Linux; integration never silently skips", err)
		}
	}
	p, done := newReplicationPairWith(t, "terraform-template-other", true)
	defer done()
	_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
	public := p.base
	if docker != "" {
		public = "https://example.com:" + port
	}
	p.s.PublicURL = public
	const repo = "tf-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.TerraformFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	consume, publish, ok := strings.Cut(template, "\n\n# Publish a version")
	if !ok {
		t.Fatal("the Terraform template lost its module publication", template)
	}
	modulePublish, providerPublish, ok := strings.Cut("# Publish a version"+publish, "\n\n# Provider source:")
	if !ok {
		t.Fatal("the Terraform template lost its provider publication", template)
	}
	fill := func(text string, pairs ...string) string {
		t.Helper()
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(text, pairs[n]) {
				t.Fatal("the template has no placeholder", pairs[n], text)
			}
			text = strings.ReplaceAll(text, pairs[n], pairs[n+1])
		}
		return text
	}
	// The consumer section: the credentials block for the CLI configuration,
	// the commented module block for the configuration, then the command.
	var credentials, module, command []string
	inCredentials := false
	for _, line := range strings.Split(consume, "\n") {
		switch {
		case strings.HasPrefix(line, "credentials "):
			inCredentials = true
			credentials = append(credentials, line)
		case inCredentials:
			credentials = append(credentials, line)
			inCredentials = line != "}"
		case strings.HasPrefix(line, "# module ") || strings.HasPrefix(line, "#   ") || line == "# }":
			module = append(module, strings.TrimPrefix(line, "# "))
		case line != "" && !strings.HasPrefix(line, "#"):
			command = append(command, line)
		}
	}
	if len(credentials) != 3 || len(module) != 4 || !slices.Equal(command, []string{"tofu init"}) {
		t.Fatal("the Terraform template changed shape", credentials, module, command)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(credentials[0], `credentials "`), `" {`)

	private := t.TempDir()
	write := func(name string, body []byte) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil || os.WriteFile(path, body, 0o644) != nil {
			t.Fatal("write", name, err)
		}
		return path
	}
	// A writer publishes greeter 1.0.0 and a signed cratectl provider 1.0.0
	// with the template's curl lines; the host's curl trusts the CA (and, for
	// a container's name, resolves it to loopback) through its .curlrc.
	var archive bytes.Buffer
	zipped := gzip.NewWriter(&archive)
	tarred := tar.NewWriter(zipped)
	main := []byte("output \"greeting\" {\n  value = \"template module\"\n}\n")
	tarred.WriteHeader(&tar.Header{Name: "main.tf", Mode: 0o644, Size: int64(len(main)), Typeflag: tar.TypeReg})
	tarred.Write(main)
	if tarred.Close() != nil || zipped.Close() != nil {
		t.Fatal("module archive")
	}
	write("publish/module.tar.gz", archive.Bytes())
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	key, err := crypt.NewOpenPGPEd25519Fixture(bytes.Repeat([]byte{7}, 32), created, "cratectl template publisher <template@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	var plugin bytes.Buffer
	pluginZip := zip.NewWriter(&plugin)
	header := &zip.FileHeader{Name: "terraform-provider-cratectl_v1.0.0", Method: zip.Deflate}
	header.SetMode(0o755)
	if f, err := pluginZip.CreateHeader(header); err != nil {
		t.Fatal(err)
	} else {
		f.Write([]byte("#!/bin/sh\n# tofu init installs this inert placeholder without running it\nexit 1\n"))
	}
	if pluginZip.Close() != nil {
		t.Fatal("provider archive")
	}
	type file struct {
		name string
		body []byte
	}
	stem := "terraform-provider-cratectl_1.0.0"
	files := []file{{stem + "_linux_" + runtime.GOARCH + ".zip", plugin.Bytes()}, {stem + "_manifest.json", []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)}}
	var sums strings.Builder
	for _, f := range files {
		sums.WriteString(crypt.Digest(f.body) + "  " + f.name + "\n")
	}
	signature, err := key.DetachSign([]byte(sums.String()), created)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, file{stem + "_SHA256SUMS", []byte(sums.String())}, file{stem + "_SHA256SUMS.sig", signature}, file{"signing-key.asc", key.PublicKey()})
	var release bytes.Buffer
	releaseTar := tar.NewWriter(&release)
	for _, f := range files {
		releaseTar.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		releaseTar.Write(f.body)
	}
	if releaseTar.Close() != nil {
		t.Fatal("release archive")
	}
	write("publish/release.tar", release.Bytes())
	writerToken := write("private/writer.token", []byte(p.sourceOwner))
	curlrc := "cacert = \"" + p.caFile + "\"\n"
	if docker != "" {
		curlrc += "resolve = \"example.com:" + port + ":127.0.0.1\"\n"
	}
	write("curl-home/.curlrc", []byte(curlrc))
	for _, step := range []struct{ label, script string }{
		{"module", fill(modulePublish, "/private/path/writer.token", writerToken, "NAMESPACE/NAME/SYSTEM/VERSION", "example/greeter/null/1.0.0")},
		{"provider", fill("# Provider source:"+providerPublish, "/private/path/writer.token", writerToken, "TYPE/VERSION", "cratectl/1.0.0")},
	} {
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", step.script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(private, "publish"), &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + filepath.Join(private, "curl-home")}
		if err := cmd.Run(); err != nil {
			t.Fatal("publish the "+step.label+" with the template's curl", err, out.String())
		}
	}
	// A reader's CLI configuration is the template's credentials block; the
	// configuration uses its module block and the provider source it names.
	write("work/tofurc", []byte(fill(strings.Join(credentials, "\n")+"\n", "READER_TOKEN", reader)))
	write("work/ca.crt", mustRead(t, p.caFile))
	write("work/project/main.tf", []byte(fill(strings.Join(module, "\n")+"\n", "NAMESPACE/NAME/SYSTEM", "example/greeter/null")+
		"terraform {\n  required_providers {\n    cratectl = {\n      source  = \""+host+"/"+repo+"/cratectl\"\n      version = \"1.0.0\"\n    }\n  }\n}\n"))
	work := filepath.Join(private, "work")
	var out bytes.Buffer
	var cmd *exec.Cmd
	if docker != "" {
		linuxClientReady(t, docker)
		cmd = exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-terraform-template", "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
			"--add-host", "example.com:host-gateway", "-v", work+":/work", "-v", tofu+":/usr/local/bin/tofu:ro", "-w", "/work/project",
			"-e", "PATH=/usr/local/bin:/usr/bin:/bin", "-e", "HOME=/work", "-e", "TF_CLI_CONFIG_FILE=/work/tofurc", "-e", "SSL_CERT_FILE=/work/ca.crt",
			"-e", "TF_IN_AUTOMATION=1", "-e", "CHECKPOINT_DISABLE=1", linuxClientImage, "sh", "-eu", "-c", command[0])
	} else {
		cmd = exec.Command("/bin/sh", "-eu", "-c", command[0])
		cmd.Dir = filepath.Join(work, "project")
		cmd.Env = []string{"PATH=" + filepath.Dir(tofu) + ":/usr/bin:/bin", "HOME=" + work, "TF_CLI_CONFIG_FILE=" + filepath.Join(work, "tofurc"),
			"SSL_CERT_FILE=" + filepath.Join(work, "ca.crt"), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"}
	}
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatal("tofu init through the template", err, out.String())
	}
	t.Log(out.String())
	installed := "Installed " + host + "/" + repo + "/cratectl v1.0.0 (signed"
	if !strings.Contains(out.String(), installed) {
		t.Fatal("OpenTofu did not install the signed provider", out.String())
	}
	if got, err := os.ReadFile(filepath.Join(work, "project/.terraform/modules/example/main.tf")); err != nil || !bytes.Equal(got, main) {
		t.Fatal("the installed module", err, string(got))
	}
	if got, err := os.ReadFile(filepath.Join(work, "project/.terraform/providers", host, repo, "cratectl/1.0.0/linux_"+runtime.GOARCH, "terraform-provider-cratectl_v1.0.0")); err != nil ||
		!strings.Contains(string(got), "inert placeholder") {
		t.Fatal("the installed provider", err, string(got))
	}
}

// The generic template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, stock curl reads a
// reader's Authorization header from the private config file the template
// names and downloads a published file with exactly its bytes, verifying
// the server with the CA the template passes. Without that CA the same
// download is refused before any request reaches the server, and a refused
// credential fails the command rather than saving the error as the file.
func TestClientConfigurationGenericTemplateWorksWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "generic-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "generic-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	content := bytes.Repeat([]byte("generic template bytes\n"), 200)
	if w := nugetHTTP(t, p.s, p.sourceOwner, "PUT", "/r/"+repo+"/tools/release-1.0.0.bin", content, "application/octet-stream"); w.Code != 201 {
		t.Fatal("publish the file", w.Code, w.Body.String())
	}
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	private := t.TempDir()
	config := filepath.Join(private, "reader.curl.conf")
	if err := os.WriteFile(config, []byte("header = \"Authorization: Bearer "+reader+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := template
	for _, pair := range [][2]string{{"/private/path/reader.curl.conf", config}, {"/private/path/ca.crt", p.caFile}, {"PATH'", "tools/release-1.0.0.bin'"}} {
		if !strings.Contains(script, pair[0]) {
			t.Fatal("the generic template has no placeholder", pair[0], template)
		}
		script = strings.ReplaceAll(script, pair[0], pair[1])
	}
	untrusted := strings.Replace(script, " --cacert "+p.caFile, "", 1)
	run := func(label, script string) (string, string, error) {
		t.Helper()
		dir := filepath.Join(private, label)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command("/bin/sh", "-eu", "-c", script)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + dir}
		err := cmd.Run()
		return dir, out.String(), err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/r/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, out, err := run("untrusted", untrusted)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("curl sent a request to a server it could not verify", err, reached.Load(), out)
	}
	dir, out, err := run("trusted", script)
	if err != nil {
		t.Fatal("curl through the template", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "artifact.bin")); err != nil || !bytes.Equal(got, content) {
		t.Fatal("the downloaded file", err, out)
	}
	if err := os.WriteFile(config, []byte("header = \"Authorization: Bearer not-a-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dir, out, err := run("refused", script); err == nil || !strings.Contains(out, "401") {
		t.Fatal("curl reported success for a refused credential", err, out)
	} else if _, statErr := os.Stat(filepath.Join(dir, "artifact.bin")); statErr == nil {
		t.Fatal("curl saved the error response as the file")
	}
}
