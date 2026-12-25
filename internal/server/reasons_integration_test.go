//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// A person whose package is refused learns the reason from the client that they
// use, not only a status. Stock npm, ORAS, Helm, dotnet, gem, Conan and Git publish
// more than a repository may hold, and Maven, Composer and Git read one without a
// grant. Each prints what cratectl says (ADR 0267).
func TestStockClientsShowWhyTheyAreRefused(t *testing.T) {
	root, _ := filepath.Abs("../..")
	stock := func(name, local string) string {
		t.Helper()
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
		if _, err := os.Stat(filepath.Join(root, local)); local == "" || err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return filepath.Join(root, local)
	}
	const tenant = "reasons"
	const full, denied = "The repository is at its operator-configured quota", "Check repository grants, the exact digest and current policy"
	f := newReclaimProcesses(t, tenant)
	f.serve("cratectld-reasons")
	for name, format := range map[string]string{"pkgs": "npm", "images": "oci", "feed": "nuget", "gems": store.RubyGemsFormat, "cpp": store.ConanFormat, "code": store.VCSFormat} {
		if code, raw := f.request("POST", "/api/v1/repositories", "create-"+name, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant"}); code != 0 {
			t.Fatal("create", name, string(raw))
		}
		if code, raw := f.request("PUT", "/api/v1/repositories/"+name+"/quota", "limit-"+name, map[string]int{"max_bytes": 1}); code != 0 {
			t.Fatal("limit", name, string(raw))
		}
	}
	for name, format := range map[string]string{"private-jars": "maven", "private-php": "composer", "private-code": store.VCSFormat} {
		if code, raw := f.request("POST", "/api/v1/repositories", "create-"+name, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "restricted"}); code != 0 {
			t.Fatal("create", name, string(raw))
		}
	}
	stranger := grantActor(t, f.database.OwnerDSN, tenant, "reasons-stranger", "reader")
	host := strings.TrimPrefix(f.url(), "http://")
	hostname, _, _ := strings.Cut(host, ":")
	told := func(client, reason, out string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(strings.Join(strings.Fields(out), " "), reason) {
			t.Error(client, "did not say", reason, "but:", err, out)
		}
	}
	run := func(token string, env []string, program string, args ...string) (string, error) {
		t.Helper()
		return lifecycleClient(t, t.TempDir(), token, append([]string{"HOME=" + f.private}, env...), program, args...)
	}
	file := func(name, text string) string { t.Helper(); return lifecycleFile(t, t.TempDir(), name, []byte(text)) }

	npmrc := file("npmrc", "registry="+f.url()+"/npm/pkgs/\n//"+host+"/npm/pkgs/:_authToken="+f.admin+"\nupdate-notifier=false\nfetch-retries=0\n")
	out, err := run(f.admin, nil, stock("npm", ""), "publish", lifecycleFile(t, t.TempDir(), "words.tgz", npmTarball(t, "reason-words", "1.0.0", "module.exports=1\n")), "--userconfig", npmrc, "--cache", t.TempDir())
	told("npm publish", full, out, err)

	layer := file("layer.txt", "a layer\n")
	oras := []string{"--plain-http", "--username", "token", "--password", f.admin}
	out, err = lifecycleClient(t, filepath.Dir(layer), f.admin, []string{"HOME=" + f.private}, filepath.Join(root, ".cache/bin/oras"), append([]string{"push", host + "/images/app:1.0", "layer.txt:text/plain"}, oras...)...)
	told("oras push", full, out, err)

	chart := t.TempDir()
	lifecycleFile(t, chart, "Chart.yaml", []byte("apiVersion: v2\nname: words\nversion: 1.0.0\n"))
	helm, registry := stock("helm", ""), file("registry.json", `{}`)
	if out, err := run(f.admin, nil, helm, "package", chart, "--destination", chart); err != nil {
		t.Fatal("helm package", err, out)
	}
	if out, err := run(f.admin, nil, helm, "registry", "login", host, "--plain-http", "--username", "token", "--password", f.admin, "--registry-config", registry); err != nil {
		t.Fatal("helm login", err, out)
	}
	out, err = run(f.admin, nil, helm, "push", filepath.Join(chart, "words-1.0.0.tgz"), "oci://"+host+"/images/charts", "--plain-http", "--registry-config", registry)
	told("helm push", full, out, err)

	out, err = nugetAccessClient(t, f).publish(f.admin, "feed", "Reason.Words", "words")
	told("dotnet nuget push", full, out, err)

	gem, sources := stock("gem", ""), t.TempDir()
	lifecycleFile(t, sources, "words.gemspec", []byte("Gem::Specification.new{|s| s.name='reason-words';s.version='1.0.0';s.summary='words';s.authors=['a'];s.files=[]}\n"))
	if out, err := lifecycleClient(t, sources, f.admin, []string{"HOME=" + f.private}, gem, "build", "words.gemspec"); err != nil {
		t.Fatal("gem build", err, out)
	}
	out, err = run(f.admin, []string{"GEM_HOST_API_KEY=" + f.admin}, gem, "push", filepath.Join(sources, "reason-words-1.0.0.gem"), "--host", f.url()+"/rubygems/gems")
	told("gem push", full, out, err)

	conan, recipe, home := stock("conan", ".cache/cratectl-clients-venv/bin/conan"), t.TempDir(), t.TempDir()
	lifecycleFile(t, recipe, "conanfile.py", []byte("from conan import ConanFile\nclass Words(ConanFile):\n    name = 'words'\n    version = '1.0'\n"))
	conanEnv := []string{"CONAN_HOME=" + home, "NO_COLOR=1", "CONAN_NON_INTERACTIVE=1"}
	for _, args := range [][]string{{"export", recipe}, {"remote", "add", "cratectl", f.url() + "/conan/cpp", "--force"}, {"remote", "login", "cratectl", "token", "--password", f.admin}} {
		if out, err := run(f.admin, conanEnv, conan, args...); err != nil {
			t.Fatal("conan", args[0], err, out)
		}
	}
	out, err = run(f.admin, conanEnv, conan, "upload", "words/1.0", "--remote", "cratectl", "--confirm", "--only-recipe")
	told("conan upload", full, out, err)

	git, work := stock("git", ""), t.TempDir()
	gitEnv := func(token string) []string {
		home := t.TempDir()
		lifecycleFile(t, home, ".netrc", []byte("machine "+hostname+" login token password "+token+"\n"))
		return []string{"HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "words"}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "tag", "-a", "v1", "-m", "words"}} {
		if out, err := lifecycleClient(t, work, f.admin, gitEnv(f.admin), git, args...); err != nil {
			t.Fatal("git", args, err, out)
		}
	}
	out, err = lifecycleClient(t, work, f.admin, gitEnv(f.admin), git, "push", f.url()+"/vcs/code/team/words.git", "v1")
	told("git push", "quota", out, err)
	out, err = lifecycleClient(t, work, stranger, gitEnv(stranger), git, "ls-remote", f.url()+"/vcs/private-code/team/words.git")
	told("git ls-remote", "remote: "+denied, out, err)

	settings := file("settings.xml", `<settings><localRepository>`+t.TempDir()+`</localRepository><servers><server><id>cratectl</id><username>token</username><password>`+stranger+`</password></server></servers>`+
		`<mirrors><mirror><id>cratectl</id><mirrorOf>*</mirrorOf><url>`+f.url()+`/maven/private-jars/</url></mirror></mirrors></settings>`)
	pom := file("pom.xml", `<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><packaging>pom</packaging></project>`)
	out, err = run(stranger, []string{"JAVA_HOME=" + filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")}, filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn"), "--quiet", "--batch-mode", "--file", pom, "--settings", settings, "clean")
	told("mvn", denied, out, err)

	project := t.TempDir()
	lifecycleFile(t, project, "composer.json", []byte(`{"repositories":[{"packagist.org":false},{"type":"composer","url":"`+f.url()+`/composer/private-php/"}],"config":{"secure-http":false},"require":{"team/words":"*"}}`))
	lifecycleFile(t, project, "auth.json", []byte(`{"http-basic":{"`+host+`":{"username":"token","password":"`+stranger+`"}}}`))
	composer := stock("composer", "")
	php := filepath.Dir(stock("php", ""))
	out, err = lifecycleClient(t, project, stranger, []string{"HOME=" + f.private, "PATH=" + php + ":" + filepath.Dir(composer) + ":/usr/bin:/bin", "COMPOSER_HOME=" + t.TempDir()}, composer, "update", "--no-interaction", "--no-ansi", "--no-plugins")
	told("composer update", denied, out, err)
}
