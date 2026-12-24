//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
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

// A stranger publishes version 99.0.0 of a private package's name at the
// public source of four formats. Through a plain group the stock client takes
// the stranger's package, which shows that the attack works. Through a group
// that protects hosted names it gets the private one, also after the daemon
// was killed and while the source is down, and cannot reach the stranger's
// package by its exact version or address. Names that only the public source
// has still resolve. Retiring the private version does not free its name, and
// the protection can be turned on in a group that is in use.
func TestProtectedHostedNamesStopDependencyConfusionWithStockClients(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	client := func(name string, fallbacks ...string) string {
		t.Helper()
		for _, path := range fallbacks {
			if _, err := os.Stat(filepath.Join(root, path)); err == nil {
				return filepath.Join(root, path)
			}
		}
		found, err := exec.LookPath(name)
		if err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return found
	}
	npm := client("npm")
	pip, twine := client("pip", ".cache/cratectl-clients-venv/bin/pip"), client("twine", ".cache/cratectl-clients-venv/bin/twine")
	mvn, java := client("mvn", ".cache/apache-maven-3.10.0/bin/mvn"), filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		t.Fatal("the pinned JDK 21 is required; integration never silently skips", err)
	}
	oras := client("oras", ".cache/bin/oras")

	const tenant, own, stranger = "names-process", "1.0.0", "99.0.0"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-names")
	reader := processReader(t, f, tenant, "names-reader")

	// The public source: the stranger's greeter, and words that only it has.
	module := func(name, version string) string { return name + " " + version + "\n" }
	bodies := map[string][]byte{}
	origin, mode := recoveryOrigin(t, bodies, ".none")
	encode := func(v any) []byte {
		t.Helper()
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	pom := func(name, version, rest string) []byte {
		return []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.names</groupId><artifactId>` + name + `</artifactId><version>` + version + `</version>` + rest + `</project>`)
	}
	type descriptor struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int    `json:"size"`
	}
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	npmModule := func(name, version string) string {
		return "module.exports = '" + strings.TrimSpace(module(name, version)) + "'\n"
	}
	for name, version := range map[string]string{"greeter": stranger, "words": own} {
		tarball := npmTarball(t, name, version, npmModule(name, version))
		file := "/npm/" + name + "/-/" + name + "-" + version + ".tgz"
		bodies[file] = tarball
		bodies["/npm/"+name] = encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": version}, "versions": map[string]any{version: map[string]any{"name": name, "version": version, "main": "index.js",
			"dist": map[string]string{"tarball": origin + file, "integrity": crypt.Integrity(tarball)}}}})

		wheel, data := pythonWheel(t, name, version, "", "value = '"+strings.TrimSpace(module(name, version))+"'\n")
		bodies["/files/"+wheel] = data
		bodies["/simple/"+name+"/"] = []byte(`<!DOCTYPE html><html><body><a href="` + origin + `/files/` + wheel + `#sha256=` + crypt.Digest(data) + `">` + wheel + `</a></body></html>`)

		at := "/maven/dev/cratectl/names/" + name + "/"
		bodies[at+"maven-metadata.xml"] = []byte(`<metadata><groupId>dev.cratectl.names</groupId><artifactId>` + name + `</artifactId><versioning><latest>` + version + `</latest><release>` + version + `</release><versions><version>` + version + `</version></versions></versioning></metadata>`)
		bodies[at+version+"/"+name+"-"+version+".pom"] = pom(name, version, "")
		bodies[at+version+"/"+name+"-"+version+".jar"] = []byte(module(name, version))
		for _, file := range []string{at + "maven-metadata.xml", at + version + "/" + name + "-" + version + ".pom", at + version + "/" + name + "-" + version + ".jar"} {
			bodies[file+".sha1"] = []byte(crypt.SHA1(bodies[file]))
		}

		blob := func(media string, body []byte) descriptor {
			d := descriptor{media, "sha256:" + crypt.Digest(body), len(body)}
			bodies["/v2/names/"+name+"/blobs/"+d.Digest] = body
			return d
		}
		layer := blob("application/octet-stream", []byte(module(name, version)))
		manifest := encode(map[string]any{"schemaVersion": 2, "mediaType": manifestType, "artifactType": "application/vnd.cratectl.words", "config": blob("application/vnd.oci.empty.v1+json", []byte("{}")),
			"layers": []any{map[string]any{"mediaType": layer.MediaType, "digest": layer.Digest, "size": layer.Size, "annotations": map[string]string{"org.opencontainers.image.title": "words.txt"}}}})
		bodies["/v2/names/"+name+"/manifests/"+version] = manifest
		bodies["/v2/names/"+name+"/manifests/sha256:"+crypt.Digest(manifest)] = manifest
		bodies["/v2/names/"+name+"/tags/list"] = encode(map[string]any{"name": "names/" + name, "tags": []string{version}})
	}

	networks := []string{"::1/128"}
	cache := store.CacheSettings{FreshSeconds: 1, NegativeSeconds: 1, StaleSeconds: 3600}
	for format, settings := range map[string]store.RepositorySettings{
		"npm":   {Upstream: &upstream.Config{URL: origin + "/npm/", Networks: networks}},
		"pypi":  {Upstream: &upstream.Config{URL: origin + "/simple/", Networks: networks}, DownloadSources: []upstream.Config{{URL: origin + "/files/", Networks: networks}}, PythonIndexFormat: "html"},
		"maven": {Upstream: &upstream.Config{URL: origin + "/maven/", Networks: networks}},
		"oci":   {Upstream: &upstream.Config{URL: origin + "/v2/", Networks: networks}},
	} {
		settings.Cache = cache
		members := []string{format + "-public", format + "-own"}
		for _, repo := range []store.Repository{{Name: format + "-own", Mode: "hosted"}, {Name: format + "-public", Mode: "proxy", Settings: settings},
			{Name: format + "-plain", Mode: "group", Settings: store.RepositorySettings{Members: members}},
			{Name: format + "-safe", Mode: "group", Settings: store.RepositorySettings{Members: members, ProtectHostedNames: true}}} {
			repo.Format, repo.Access = format, "tenant"
			if code, out := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
				t.Fatal("create", repo.Name, string(out))
			}
		}
	}

	runNPM := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		home, address := t.TempDir(), f.url()+"/npm/"+repo+"/"
		config := lifecycleFile(t, home, "npmrc", []byte("registry="+address+"\n"+strings.TrimPrefix(address, "http:")+":_authToken="+token+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + home}, npm, append(args, "--userconfig", config, "--cache", filepath.Join(home, "cache"), "--ignore-scripts")...)
	}
	runPython := func(token, program string, args ...string) (string, error) {
		t.Helper()
		return lifecycleClient(t, f.private, token, []string{"HOME=" + f.private, "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1", "PIP_RETRIES=0",
			"TWINE_USERNAME=token", "TWINE_PASSWORD=" + token, "TWINE_NON_INTERACTIVE=1"}, program, args...)
	}
	mirror := mavenCentralMirror(t, f.private)
	runMaven := func(token, dir, local string, args ...string) (string, error) {
		t.Helper()
		settings := lifecycleFile(t, t.TempDir(), "settings.xml", []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+token+"</password></server></servers></settings>"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + f.private, "JAVA_HOME=" + java, "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}, mvn,
			append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
	}
	runORAS := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		return lifecycleClient(t, dir, token, []string{"HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker")}, oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
	}
	tools := filepath.Join(f.private, "tools")
	if err := os.CopyFS(tools, os.DirFS(filepath.Join(root, ".cache/cratectl-maven-replication-m2"))); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(tools, "dev/cratectl")); err != nil {
		t.Fatal(err)
	}
	if out, err := runMaven("unused", f.private, tools, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:help"); err != nil {
		t.Fatal("prepare the dependency plugin", err, out)
	}

	// The private greeter 1.0.0, published with each stock client.
	host := strings.TrimPrefix(f.url(), "http://")
	if out, err := runNPM(f.admin, "npm-own", f.private, "publish", lifecycleFile(t, t.TempDir(), "greeter.tgz", npmTarball(t, "greeter", own, npmModule("own greeter", own)))); err != nil {
		t.Fatal("npm publish", err, out)
	}
	ownWheel, ownWheelData := pythonWheel(t, "greeter", own, "", "value = 'own greeter 1.0.0'\n")
	if out, err := runPython(f.admin, twine, "upload", "--repository-url", f.url()+"/pypi/pypi-own/", lifecycleFile(t, t.TempDir(), ownWheel, ownWheelData)); err != nil {
		t.Fatal("twine upload", err, out)
	}
	source := t.TempDir()
	if out, err := runMaven(f.admin, source, tools, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-DrepositoryId=cratectl", "-Durl="+f.url()+"/r/maven-own/",
		"-DpomFile="+lifecycleFile(t, source, "model.xml", pom("greeter", own, "")), "-Dfile="+lifecycleFile(t, source, "main.jar", []byte(module("own greeter", own)))); err != nil {
		t.Fatal("deploy", err, out)
	}
	if err := os.RemoveAll(filepath.Join(tools, "dev/cratectl")); err != nil {
		t.Fatal(err)
	}
	lifecycleFile(t, source, "words.txt", []byte(module("own greeter", own)))
	if out, err := runORAS(f.admin, source, "push", host+"/oci-own/names/greeter:"+own, "words.txt:application/octet-stream"); err != nil {
		t.Fatal("oras push", err, out)
	}

	// fetch takes a package through a group and returns its text, or "" if
	// the client was refused. An empty version asks for the newest one. ORAS
	// has no such request, so it asks for the stranger's tag first.
	fetch := map[string]func(group, name, version string) (string, string){
		"npm": func(group, name, version string) (string, string) {
			dir := t.TempDir()
			lifecycleFile(t, dir, "package.json", []byte(`{"name":"app","version":"1.0.0"}`))
			if version == "" {
				version = "latest"
			}
			out, err := runNPM(reader, group, dir, "install", name+"@"+version)
			if err != nil {
				return "", out
			}
			text := string(mustRead(t, filepath.Join(dir, "node_modules", name, "index.js")))
			return strings.TrimSuffix(strings.TrimPrefix(text, "module.exports = '"), "'\n"), out
		},
		"pypi": func(group, name, version string) (string, string) {
			dest, spec := t.TempDir(), name
			if version != "" {
				spec += "==" + version
			}
			out, err := runPython(reader, pip, "install", "--no-cache-dir", "--no-deps", "--no-compile", "--only-binary", ":all:", "--target", dest, "--index-url", strings.Replace(f.url(), "://", "://token:"+reader+"@", 1)+"/pypi/"+group+"/simple/", spec)
			if err != nil {
				return "", out
			}
			found, _ := filepath.Glob(filepath.Join(dest, name, "*.py"))
			if len(found) != 1 {
				t.Fatal("installed Python modules", found)
			}
			return strings.TrimSuffix(strings.TrimPrefix(string(mustRead(t, found[0])), "value = '"), "'\n"), out
		},
		"maven": func(group, name, version string) (string, string) {
			dir := t.TempDir()
			if version == "" {
				version = "[1.0.0,)"
			}
			lifecycleFile(t, dir, "pom.xml", pom("app", "1.0.0", `<packaging>pom</packaging><repositories><repository><id>cratectl</id><url>`+f.url()+`/r/`+group+
				`/</url></repository><repository><id>central</id><url>https://repo.maven.apache.org/maven2</url><releases><enabled>false</enabled></releases></repository></repositories><dependencies>`+
				`<dependency><groupId>dev.cratectl.names</groupId><artifactId>`+name+`</artifactId><version>`+version+`</version></dependency></dependencies>`))
			local := filepath.Join(dir, "local")
			if err := os.CopyFS(local, os.DirFS(tools)); err != nil {
				t.Fatal(err)
			}
			out, err := runMaven(reader, dir, local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies", "-DoutputDirectory="+filepath.Join(dir, "lib"))
			if err != nil {
				return "", out
			}
			found, _ := filepath.Glob(filepath.Join(dir, "lib", "*.jar"))
			if len(found) != 1 {
				t.Fatal("resolved jars", found)
			}
			return strings.TrimSpace(string(mustRead(t, found[0]))), out
		},
		"oci": func(group, name, version string) (string, string) {
			tags := []string{version}
			if version == "" {
				tags = []string{stranger, own}
			}
			all := ""
			for _, tag := range tags {
				dir := t.TempDir()
				out, err := runORAS(reader, dir, "pull", host+"/"+group+"/names/"+name+":"+tag)
				if err == nil {
					return strings.TrimSpace(string(mustRead(t, filepath.Join(dir, "words.txt")))), out
				}
				all += out
			}
			return "", all
		},
	}
	formats := []string{"npm", "pypi", "maven", "oci"}
	expect := func(stage, group, name, version, want string) {
		t.Helper()
		for _, format := range formats {
			if got, out := fetch[format](format+"-"+group, name, version); got != want {
				t.Fatalf("%s: %s %s@%s through %s gave %q, want %q\n%s", stage, format, name, version, group, got, want, out)
			}
		}
	}
	const ownText, strangerText, wordsText = "own greeter 1.0.0", "greeter 99.0.0", "words 1.0.0"
	expect("control", "plain", "greeter", "", strangerText)
	expect("protected", "safe", "greeter", "", ownText)
	expect("the stranger's exact version", "safe", "greeter", stranger, "")
	expect("a public name", "safe", "words", "", wordsText)

	// The addresses that a plain group once gave out, asked of the safe one.
	var catalog struct {
		Versions map[string]struct{ Dist struct{ Tarball string } }
	}
	code, raw := f.hosted("GET", "/npm/npm-plain/greeter", nil)
	if code != 200 || json.Unmarshal(raw, &catalog) != nil || catalog.Versions[stranger].Dist.Tarball == "" {
		t.Fatal("npm catalog of the plain group", code)
	}
	code, raw = f.hosted("GET", "/pypi/pypi-plain/simple/greeter/", nil)
	_, link, _ := strings.Cut(string(raw), `href="`)
	link, _, found := strings.Cut(link[strings.LastIndex(link[:strings.Index(link, "greeter-99")], `"`)+1:], "#")
	if code != 200 || !found {
		t.Fatal("PyPI index of the plain group", code, string(raw))
	}
	pinned := map[string]string{"npm": catalog.Versions[stranger].Dist.Tarball, "pypi": link,
		"maven": "/r/maven-plain/dev/cratectl/names/greeter/99.0.0/greeter-99.0.0.jar", "oci": "/v2/oci-plain/names/greeter/manifests/sha256:" + crypt.Digest(bodies["/v2/names/greeter/manifests/99.0.0"])}
	for _, format := range formats {
		at := strings.TrimPrefix(pinned[format], f.url())
		if code, _ := f.hosted("GET", at, nil); code != 200 {
			t.Fatal("the plain group's own address", format, at, code)
		}
		if code, body := f.hosted("GET", strings.Replace(at, "-plain/", "-safe/", 1), nil); code < 400 || code >= 500 {
			t.Fatal("the safe group served the stranger's address", format, at, code, len(body))
		}
	}

	_ = serve.Process.Kill()
	_ = serve.Wait()
	mode.Store(2)
	f.serve("cratectld-names-restarted")
	time.Sleep(2 * recoveryNegative)
	expect("after a kill while the source is down", "safe", "greeter", "", ownText)
	mode.Store(0)

	paths := map[string]string{"npm": store.NPMPath("greeter", own), "pypi": ownWheel, "maven": "dev/cratectl/names/greeter/1.0.0/greeter-1.0.0.jar"}
	code, raw = f.request("GET", "/api/v1/repositories/oci-own/artifacts?limit=100", "", nil)
	var listed struct {
		Items []store.Artifact `json:"items"`
	}
	if code != 0 || json.Unmarshal(raw, &listed) != nil {
		t.Fatal("list images", string(raw))
	}
	for _, a := range listed.Items {
		if strings.Contains(a.Path, "/manifests/") {
			paths["oci"] = a.Path
		}
	}
	for _, format := range formats {
		if raw, ok := lifecycleThroughProcesses(f, format+"-own", paths[format], "delete"); !ok {
			t.Fatal("retire", format, paths[format], string(raw))
		}
	}
	expect("a retired private version", "safe", "greeter", "", "")
	for _, format := range formats {
		if raw, ok := lifecycleThroughProcesses(f, format+"-own", paths[format], "restore"); !ok {
			t.Fatal("restore", format, string(raw))
		}
		address := "/api/v1/repositories/" + format + "-plain/configuration"
		change := store.ConfigurationRequest{ExpectedRevision: 0, Reason: "Protect our names", DryRun: true,
			Settings: &store.RepositorySettings{Members: []string{format + "-public", format + "-own"}, ProtectHostedNames: true}}
		var current struct {
			SourceRevision int64 `json:"source_revision"`
		}
		if code, raw := f.request("GET", address, "", nil); code != 0 || json.Unmarshal(raw, &current) != nil {
			t.Fatal("read the configuration", string(raw))
		}
		change.ExpectedRevision = current.SourceRevision
		if code, raw := f.request("PUT", address, "", change); code != 0 {
			t.Fatal("preview the configuration", format, string(raw))
		}
		change.DryRun = false
		if code, raw := f.request("PUT", address, "protect-"+format, change); code != 0 {
			t.Fatal("configure", format, string(raw))
		}
	}
	expect("once the plain group protects its names", "plain", "greeter", "", ownText)
	expect("a public name there", "plain", "words", "", wordsText)
}
