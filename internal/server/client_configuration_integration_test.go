//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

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
