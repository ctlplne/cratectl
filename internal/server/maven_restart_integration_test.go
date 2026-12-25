//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/xml"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock Maven against a real cratectld process, as for npm above, with a
// project that needs more than one plain artifact. The hosted greeter
// inherits from a published parent POM, the parent imports the origin's BOM,
// the BOM alone gives greeter's dependency words its version, and the project
// also takes a second greeter file by its classifier.
//
// An upload cut off midway publishes no version, and a jar the origin breaks
// off is neither served nor kept. After the daemon is killed and restarted
// with the origin down, Maven resolves the whole project through the group
// that reserves the hosted names, with every file exact. A group that asks
// the origin first stops instead. A released version cannot be replaced,
// publication continues, and a version range then finds the newer release.
func TestMavenSurviveDaemonRestartAndInterruptedTransfers(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mvn, java := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn"), filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	for _, tool := range []string{mvn, filepath.Join(java, "bin/java")} {
		if _, err := os.Stat(tool); err != nil {
			t.Fatal("pinned stock Maven 3.10.0 and JDK 21 are required; integration never silently skips", err)
		}
	}
	// Maven's own plugins persist in a project-owned repository between runs.
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	if err := os.MkdirAll(plugins, 0o700); err != nil {
		t.Fatal(err)
	}
	const tenant, hosted, remote = "maven-process", "dev.cratectl.hosted", "dev.cratectl.remote"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-maven")
	reader := processReader(t, f, tenant, "maven-reader")

	project := func(group, artifact, version, rest string) []byte {
		return []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>` + group + `</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version>` + rest + `</project>`)
	}
	dependency := func(group, artifact, rest string) string {
		return `<dependency><groupId>` + group + `</groupId><artifactId>` + artifact + `</artifactId>` + rest + `</dependency>`
	}
	words := []byte(strings.Repeat("remote words\n", 4000))
	bodies := map[string][]byte{
		"/dev/cratectl/remote/words/1.0.0/words-1.0.0.jar": words,
		"/dev/cratectl/remote/words/1.0.0/words-1.0.0.pom": project(remote, "words", "1.0.0", ""),
		"/dev/cratectl/remote/words-bom/1.0.0/words-bom-1.0.0.pom": project(remote, "words-bom", "1.0.0", `<packaging>pom</packaging><dependencyManagement><dependencies>`+
			dependency(remote, "words", `<version>1.0.0</version>`)+`</dependencies></dependencyManagement>`),
	}
	for path, body := range maps.Clone(bodies) {
		bodies[path+".sha1"] = []byte(crypt.SHA1(body))
	}
	origin, mode := recoveryOrigin(t, bodies, ".jar")
	for _, repo := range []store.Repository{{Name: "pkgs", Mode: "hosted"},
		{Name: "remote", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin + "/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}}},
		{Name: "all", Mode: "group", Settings: store.RepositorySettings{Members: []string{"remote", "pkgs"}, NamespaceOwners: map[string]string{"dev/cratectl/hosted/": "pkgs"}}},
		{Name: "remote-first", Mode: "group", Settings: store.RepositorySettings{Members: []string{"remote", "pkgs"}}}} {
		repo.Format, repo.Access = "maven", "tenant"
		if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(out))
		}
	}

	mirror := mavenCentralMirror(t, f.private)
	run := func(token, dir, local string, args ...string) (string, error) {
		t.Helper()
		settings := filepath.Join(t.TempDir(), "settings.xml")
		if err := os.WriteFile(settings, []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+token+"</password></server></servers></settings>"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, mvn, append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	write := func(dir, name string, body []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	deploy := func(pom []byte, files ...[]byte) (string, error) {
		t.Helper()
		dir := t.TempDir()
		model := write(dir, "model.xml", pom)
		args := []string{"org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-DpomFile=" + model, "-DrepositoryId=cratectl", "-Durl=" + reclaimPublicURL + "/r/pkgs/"}
		if len(files) == 0 {
			args = append(args, "-Dfile="+model, "-Dpackaging=pom")
		} else {
			args = append(args, "-Dfile="+write(dir, "main.jar", files[0]))
		}
		if len(files) > 1 {
			args = append(args, "-Dfiles="+write(dir, "extra.jar", files[1]), "-Dclassifiers=extra", "-Dtypes=jar")
		}
		return run(f.admin, dir, plugins, args...)
	}
	greeterPOM := func(version string) []byte {
		return []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>` + hosted + `</groupId><artifactId>greeter-parent</artifactId><version>1.0.0</version></parent>` +
			`<artifactId>greeter</artifactId><version>` + version + `</version><dependencies>` + dependency(remote, "words", "") + `</dependencies></project>`)
	}
	// resolve copies every file the project needs with fresh local copies of
	// the hosted and remote artifacts. Central is off for the project itself.
	// It is refused over the named file when refused is set.
	tools := filepath.Join(f.private, "tools")
	if err := os.CopyFS(tools, os.DirFS(plugins)); err != nil {
		t.Fatal(err)
	}
	// Deploying leaves the metadata of what it published there.
	if err := os.RemoveAll(filepath.Join(tools, "dev/cratectl")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(reader, f.private, tools, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:help"); err != nil {
		t.Fatal("prepare the dependency plugin", err, out)
	}
	resolve := func(refused, why, group, version string, files map[string][]byte) {
		t.Helper()
		dir := t.TempDir()
		write(dir, "pom.xml", project("dev.cratectl.app", "app", "1.0.0", `<packaging>pom</packaging><repositories><repository><id>cratectl</id><url>`+reclaimPublicURL+`/r/`+group+
			`/</url></repository><repository><id>central</id><url>https://repo.maven.apache.org/maven2</url><releases><enabled>false</enabled></releases></repository></repositories><dependencies>`+
			dependency(hosted, "greeter", `<version>`+version+`</version>`)+dependency(hosted, "greeter", `<version>`+version+`</version><classifier>extra</classifier>`)+`</dependencies>`))
		local := filepath.Join(dir, "local")
		if err := os.CopyFS(local, os.DirFS(tools)); err != nil {
			t.Fatal(err)
		}
		out, err := run(reader, dir, local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies", "-DoutputDirectory="+filepath.Join(dir, "lib"))
		if refused != "" {
			if err == nil || !strings.Contains(out, refused) {
				t.Fatal(why, "want a refusal of", refused, err, out)
			}
			return
		}
		if err != nil {
			t.Fatal(why, err, out)
		}
		found, err := os.ReadDir(filepath.Join(dir, "lib"))
		if err != nil || len(found) != len(files) {
			t.Fatal(why, "resolved", found, err)
		}
		for name, body := range files {
			if crypt.Digest(mustRead(t, filepath.Join(dir, "lib", name))) != crypt.Digest(body) {
				t.Fatal(why, "wrong bytes for", name)
			}
		}
	}
	versions := func(repo string) string {
		t.Helper()
		code, body := f.hosted("GET", "/r/"+repo+"/dev/cratectl/hosted/greeter/maven-metadata.xml", nil)
		var model mavenMetadata
		if code != http.StatusOK || xml.Unmarshal(body, &model) != nil || model.Versioning == nil {
			t.Fatal("maven-metadata.xml", repo, code, string(body))
		}
		return strings.Join(model.Versioning.Versions, ",")
	}

	greeter, extra := []byte(strings.Repeat("hosted greeter\n", 400)), []byte("hosted greeter's extra file\n")
	if out, err := deploy(project(hosted, "greeter-parent", "1.0.0", `<packaging>pom</packaging><dependencyManagement><dependencies>`+
		dependency(remote, "words-bom", `<version>1.0.0</version><type>pom</type><scope>import</scope>`)+`</dependencies></dependencyManagement>`)); err != nil {
		t.Fatal("deploy the parent", err, out)
	}
	if out, err := deploy(greeterPOM("1.0.0"), greeter, extra); err != nil {
		t.Fatal("deploy", err, out)
	}
	second := []byte(strings.Repeat("second greeter\n", 4000))
	const cut = "/r/pkgs/dev/cratectl/hosted/greeter/2.0.0/greeter-2.0.0.jar"
	interruptRequest(t, f, "PUT", cut, "application/java-archive", second)
	if code, _ := f.hosted("GET", cut, nil); code != http.StatusNotFound {
		t.Fatal("an interrupted upload left a file", code)
	}
	if got := versions("pkgs"); got != "1.0.0" {
		t.Fatal("an interrupted upload listed a version", got)
	}

	files := map[string][]byte{"greeter-1.0.0.jar": greeter, "greeter-1.0.0-extra.jar": extra, "words-1.0.0.jar": words}
	mode.Store(1)
	resolve("dev.cratectl.remote:words:jar:1.0.0", "a jar the origin broke off", "all", "1.0.0", nil)
	mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	resolve("", "after the origin recovered", "all", "1.0.0", files)
	resolve("", "through the group that asks the origin first", "remote-first", "1.0.0", files)
	remembered := time.Now().Add(recoveryNegative)

	_ = serve.Process.Kill()
	_ = serve.Wait()
	mode.Store(2)
	f.serve("cratectld-maven-restarted")
	resolve("", "after the restart with the origin down", "all", "1.0.0", files)
	time.Sleep(time.Until(remembered))
	resolve("dev.cratectl.hosted:greeter:pom:1.0.0", "an unreserved name with the origin down", "remote-first", "1.0.0", nil)
	if out, err := deploy(greeterPOM("1.0.0"), second, extra); err == nil || !strings.Contains(out, "409") {
		t.Fatal("want a refusal to replace a released version", err, out)
	}
	if out, err := deploy(greeterPOM("2.0.0"), second, extra); err != nil {
		t.Fatal("deploy the version whose first upload was cut off", err, out)
	}
	if got := versions("all"); got != "1.0.0,2.0.0" {
		t.Fatal("versions after the restart", got)
	}
	resolve("", "a version range after the restart", "all", "[1.0.0,)", map[string][]byte{"greeter-2.0.0.jar": second, "greeter-2.0.0-extra.jar": extra, "words-1.0.0.jar": words})
}
