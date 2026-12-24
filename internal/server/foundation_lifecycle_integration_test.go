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
	"slices"
	"strings"
	"testing"
	"time"

	crates "ctlplne.dev/cratectl/internal/cargo"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// lifecycleClient runs a stock client away from the user's own settings and
// hides a token it prints.
func lifecycleClient(t *testing.T, dir, token string, env []string, program string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir, cmd.Env = dir, append([]string{"PATH=" + filepath.Dir(program) + ":/usr/bin:/bin", "NO_PROXY=*", "no_proxy=*"}, env...)
	out, err := cmd.CombinedOutput()
	return strings.ReplaceAll(string(out), token, "[redacted]"), err
}

func lifecycleFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The following journeys take versions published with each format's stock
// client through real daemon and worker processes: a keep-one policy retires
// the previous version, a restore returns its exact bytes, a hold on one of
// its files outlasts a killed daemon and keeps all of them, a schedule
// retires it again, and a purge and a collection remove its bytes. At every
// stage the client gets the current version, and the previous one only while
// it is there.

func TestGenericFilesRetireRestoreAndCollectWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant, repo = "generic-life", "files"
	f := newReclaimProcesses(t, tenant)
	files := map[string][]byte{"app/app-1.0.tgz": []byte("previous release\n"), "app/app-2.0.tgz": []byte("current release\n"), "docs/readme.txt": []byte("the only file here\n")}
	old := []string{"app/app-1.0.tgz"}
	hostedLifecycle{tenant: tenant, format: "generic", repo: repo, loopback: true, route: "/r/" + repo + "/", held: old,
		publish: func() (map[string][]byte, []string) {
			publishWithCurl(f, "/r/"+repo+"/", files, old)
			return files, old
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			header := lifecycleFile(t, t.TempDir(), "header", []byte("Authorization: Bearer "+reader+"\n"))
			for path, data := range files {
				body := filepath.Join(t.TempDir(), "body")
				code, err := lifecycleClient(t, f.private, reader, nil, curl, "--silent", "--noproxy", "*", "--output", body, "--write-out", "%{http_code}", "--header", "@"+header, f.url()+"/r/"+repo+"/"+path)
				present := visible || !slices.Contains(old, path)
				if err != nil || present != (code == "200") || !present && code != "404" || present && !bytes.Equal(mustRead(t, body), data) {
					t.Fatal(stage, "curl", path, code, err)
				}
			}
		}}.run(f)
}

func TestNPMPackagesRetireRestoreAndCollectWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	const tenant, repo, name = "npm-life", "pkgs", "lifecycle-words"
	f := newReclaimProcesses(t, tenant)
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		address := f.url() + "/npm/" + repo + "/"
		config := lifecycleFile(t, home, "npmrc", []byte("registry="+address+"\n"+strings.TrimPrefix(address, "http:")+":_authToken="+token+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + home}, npm, append(args, "--userconfig", config, "--cache", filepath.Join(home, "cache"), "--ignore-scripts")...)
	}
	module := func(version string) string { return "module.exports = 'words " + version + "'\n" }
	hostedLifecycle{tenant: tenant, format: "npm", repo: repo, loopback: true, route: "/npm/" + repo + "/", held: []string{store.NPMPath(name, "1.0.0")},
		publish: func() (map[string][]byte, []string) {
			files := map[string][]byte{}
			for _, version := range []string{"1.0.0", "2.0.0"} {
				tarball := npmTarball(t, name, version, module(version))
				if out, err := run(f.admin, f.private, "publish", lifecycleFile(t, t.TempDir(), "words.tgz", tarball)); err != nil {
					t.Fatal("npm publish", version, err, out)
				}
				files[store.NPMPath(name, version)] = tarball
			}
			return files, []string{store.NPMPath(name, "1.0.0")}
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			out, err := run(reader, f.private, "view", name, "versions", "--json")
			want := map[bool][]string{true: {`["1.0.0","2.0.0"]`}, false: {`["2.0.0"]`, `"2.0.0"`}}[visible]
			if got := strings.Join(strings.Fields(out), ""); err != nil || !slices.Contains(want, got) {
				t.Fatal(stage, "npm view", err, out)
			}
			for spec, version := range map[string]string{"latest": "2.0.0", "1.0.0": "1.0.0"} {
				dir := t.TempDir()
				lifecycleFile(t, dir, "package.json", []byte(`{"name":"app","version":"1.0.0"}`))
				out, err := run(reader, dir, "install", name+"@"+spec)
				if version == "1.0.0" && !visible {
					if err == nil || !strings.Contains(out, "ETARGET") {
						t.Fatal(stage, "npm installed a retired version", err, out)
					}
					continue
				}
				if err != nil || string(mustRead(t, filepath.Join(dir, "node_modules", name, "index.js"))) != module(version) {
					t.Fatal(stage, "npm install", spec, err, out)
				}
			}
		}}.run(f)
}

func TestPythonDistributionsRetireRestoreAndCollectWithStockPip(t *testing.T) {
	root, _ := filepath.Abs("../..")
	client := func(name string) string {
		t.Helper()
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		path := filepath.Join(root, ".cache/cratectl-clients-venv/bin", name)
		if _, err := os.Stat(path); err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return path
	}
	pip, twine := client("pip"), client("twine")
	const tenant, repo = "pypi-life", "pkgs"
	f := newReclaimProcesses(t, tenant)
	run := func(token, program string, args ...string) (string, error) {
		t.Helper()
		return lifecycleClient(t, f.private, token, []string{"HOME=" + f.private, "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1", "PIP_RETRIES=0",
			"TWINE_USERNAME=token", "TWINE_PASSWORD=" + token, "TWINE_NON_INTERACTIVE=1"}, program, args...)
	}
	files := map[string][]byte{}
	wheels := map[string][]string{}
	for _, version := range []string{"1.0", "2.0"} {
		for _, python := range []string{"py3", "py2"} {
			name, data := pythonWheelTagged(t, "lifecycle_words", version, "", "value = '"+version+"'\n", python)
			files[name], wheels[version] = data, append(wheels[version], name)
		}
	}
	hostedLifecycle{tenant: tenant, format: "pypi", repo: repo, loopback: true, held: wheels["1.0"],
		publish: func() (map[string][]byte, []string) {
			for _, version := range []string{"1.0", "2.0"} {
				for _, name := range wheels[version] {
					if out, err := run(f.admin, twine, "upload", "--repository-url", f.url()+"/pypi/"+repo+"/", lifecycleFile(t, t.TempDir(), name, files[name])); err != nil {
						t.Fatal("twine upload", name, err, out)
					}
				}
			}
			return files, wheels["1.0"]
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			index := strings.Replace(f.url(), "://", "://token:"+reader+"@", 1) + "/pypi/" + repo + "/simple/"
			out, err := run(reader, pip, "index", "versions", "--no-cache-dir", "--index-url", index, "lifecycle-words")
			if want := map[bool]string{true: "Available versions: 2.0, 1.0\n", false: "Available versions: 2.0\n"}[visible]; err != nil || !strings.Contains(out, want) {
				t.Fatal(stage, "pip index versions", err, out)
			}
			for spec, version := range map[string]string{"": "2.0", "==1.0": "1.0"} {
				dest := t.TempDir()
				out, err := run(reader, pip, "download", "--no-cache-dir", "--no-deps", "--only-binary", ":all:", "--dest", dest, "--index-url", index, "lifecycle-words"+spec)
				if version == "1.0" && !visible {
					if err == nil || !strings.Contains(out, "No matching distribution") {
						t.Fatal(stage, "pip downloaded a retired version", err, out)
					}
					continue
				}
				name := wheels[version][0]
				if err != nil || !bytes.Equal(mustRead(t, filepath.Join(dest, name)), files[name]) {
					t.Fatal(stage, "pip download", spec, err, out)
				}
			}
		}}.run(f)
}

// mavenTools prepares a local Maven repository that holds Maven's own plugins
// and none of the fixtures' artifacts. The plugins persist between runs in a
// project-owned repository, which a new machine does not have yet.
func mavenTools(t *testing.T, root, private string, run func(local string, args ...string) (string, error)) string {
	t.Helper()
	kept, tools := filepath.Join(root, ".cache/cratectl-maven-replication-m2"), filepath.Join(private, "tools")
	if err := os.MkdirAll(kept, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(tools, os.DirFS(kept)); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(tools, "dev/cratectl")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(tools, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:help"); err != nil {
		t.Fatal("prepare the dependency plugin", err, out)
	}
	return tools
}

func TestMavenArtifactsRetireRestoreAndCollectWithStockMaven(t *testing.T) {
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
	const tenant, repo, group = "maven-life", "libs", "dev.cratectl.life"
	f := newReclaimProcesses(t, tenant)
	mirror := mavenCentralMirror(t, f.private)
	run := func(token, dir, local string, args ...string) (string, error) {
		t.Helper()
		settings := lifecycleFile(t, t.TempDir(), "settings.xml", []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+token+"</password></server></servers></settings>"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + f.private, "JAVA_HOME=" + java, "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}, mvn,
			append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
	}
	tools := mavenTools(t, root, f.private, func(local string, args ...string) (string, error) { return run("unused", f.private, local, args...) })
	pom := func(artifact, version, rest string) []byte {
		return []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>` + group + `</groupId><artifactId>` + artifact + `</artifactId><version>` + version + `</version>` + rest + `</project>`)
	}
	files := map[string][]byte{}
	paths := map[string][]string{}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		at := "dev/cratectl/life/words/" + version + "/words-" + version
		for suffix, data := range map[string][]byte{".jar": []byte("words " + version + "\n"), ".pom": pom("words", version, ""), "-extra.jar": []byte("extra words " + version + "\n")} {
			files[at+suffix], paths[version] = data, append(paths[version], at+suffix)
		}
		slices.Sort(paths[version])
	}
	hostedLifecycle{tenant: tenant, format: "maven", repo: repo, loopback: true, route: "/r/" + repo + "/", held: paths["1.0.0"],
		publish: func() (map[string][]byte, []string) {
			for _, version := range []string{"1.0.0", "2.0.0"} {
				dir := t.TempDir()
				at := "dev/cratectl/life/words/" + version + "/words-" + version
				if out, err := run(f.admin, dir, tools, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-DrepositoryId=cratectl", "-Durl="+f.url()+"/r/"+repo+"/",
					"-DpomFile="+lifecycleFile(t, dir, "model.xml", files[at+".pom"]), "-Dfile="+lifecycleFile(t, dir, "main.jar", files[at+".jar"]),
					"-Dfiles="+lifecycleFile(t, dir, "extra.jar", files[at+"-extra.jar"]), "-Dclassifiers=extra", "-Dtypes=jar"); err != nil {
					t.Fatal("deploy", version, err, out)
				}
			}
			if err := os.RemoveAll(filepath.Join(tools, "dev/cratectl")); err != nil {
				t.Fatal(err)
			}
			return files, paths["1.0.0"]
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			for request, version := range map[string]string{"[1.0.0,)": "2.0.0", "1.0.0": "1.0.0"} {
				dir := t.TempDir()
				dependency := `<dependency><groupId>` + group + `</groupId><artifactId>words</artifactId><version>` + request + `</version>`
				lifecycleFile(t, dir, "pom.xml", pom("app", "1.0.0", `<packaging>pom</packaging><repositories><repository><id>cratectl</id><url>`+f.url()+`/r/`+repo+
					`/</url></repository><repository><id>central</id><url>https://repo.maven.apache.org/maven2</url><releases><enabled>false</enabled></releases></repository></repositories><dependencies>`+
					dependency+`</dependency>`+dependency+`<classifier>extra</classifier></dependency></dependencies>`))
				local := filepath.Join(dir, "local")
				if err := os.CopyFS(local, os.DirFS(tools)); err != nil {
					t.Fatal(err)
				}
				out, err := run(reader, dir, local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies", "-DoutputDirectory="+filepath.Join(dir, "lib"))
				if version == "1.0.0" && !visible {
					if err == nil || !strings.Contains(out, group+":words:") {
						t.Fatal(stage, "Maven resolved a retired version", err, out)
					}
					continue
				}
				if err != nil {
					t.Fatal(stage, "Maven", request, err, out)
				}
				for _, suffix := range []string{".jar", "-extra.jar"} {
					name := "words-" + version + suffix
					if !bytes.Equal(mustRead(t, filepath.Join(dir, "lib", name)), files["dev/cratectl/life/words/"+version+"/"+name]) {
						t.Fatal(stage, "wrong bytes for", name)
					}
				}
			}
		}}.run(f)
}

func TestCargoCratesRetireRestoreAndCollectWithStockCargo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	cargo := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin/cargo")
	if _, err := os.Stat(cargo); err != nil {
		if cargo, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
	}
	const tenant, repo, name = "cargo-life", "crates", "lifecycle-words"
	f := newReclaimProcesses(t, tenant)
	run := func(token, dir string, args ...string) (string, string, error) {
		t.Helper()
		home := t.TempDir()
		index, _ := json.Marshal("sparse+" + f.url() + "/cargo/" + repo + "/index/")
		lifecycleFile(t, home, "config.toml", []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"))
		env := []string{"HOME=" + home, "CARGO_HOME=" + home, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token, "CARGO_HTTP_CAINFO=" + f.ca, "CARGO_TERM_COLOR=never", "CARGO_TARGET_DIR=" + filepath.Join(dir, "target")}
		rustup := os.Getenv("RUSTUP_HOME")
		if user, err := os.UserHomeDir(); rustup == "" && err == nil {
			rustup = filepath.Join(user, ".rustup")
		}
		if _, err := os.Stat(rustup); err == nil {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		out, err := lifecycleClient(t, dir, token, env, cargo, args...)
		return home, out, err
	}
	crate := func(name, version, body, rest string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		lifecycleFile(t, dir, "Cargo.toml", []byte("[package]\nname = \""+name+"\"\nversion = \""+version+"\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl lifecycle fixture\"\n"+rest))
		lifecycleFile(t, filepath.Join(dir, "src"), "lib.rs", []byte(body))
		return dir
	}
	published := map[string][]byte{}
	path := func(version string) string {
		t.Helper()
		out, err := crates.ArtifactPath(name, version)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hostedLifecycle{tenant: tenant, format: "cargo", repo: repo, held: []string{path("1.0.0")},
		publish: func() (map[string][]byte, []string) {
			files := map[string][]byte{}
			for _, version := range []string{"1.0.0", "2.0.0"} {
				dir := crate(name, version, "pub const WORD: &str = \""+version+"\";\n", "")
				if _, out, err := run(f.admin, dir, "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify"); err != nil {
					t.Fatal("cargo publish", version, err, out)
				}
				found := []string{filepath.Join(dir, "target", "package", name+"-"+version+".crate")}
				if nested, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*", name+"-"+version+".crate")); len(nested) > 0 {
					found = nested
				}
				published[version] = mustRead(t, found[0])
				files[path(version)] = published[version]
			}
			return files, []string{path("1.0.0")}
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			for request, version := range map[string]string{">=1.0.0": "2.0.0", "=1.0.0": "1.0.0"} {
				app := crate("lifecycle-app", "0.1.0", "// consumer\n", "[dependencies]\n"+name+" = { version = \""+request+"\", registry = \"cratectl\" }\n")
				home, out, err := run(reader, app, "fetch")
				if version == "1.0.0" && !visible {
					if err == nil || !strings.Contains(out, name) {
						t.Fatal(stage, "cargo fetched a retired version", err, out)
					}
					continue
				}
				cached, _ := filepath.Glob(filepath.Join(home, "registry", "cache", "*", name+"-"+version+".crate"))
				if err != nil || len(cached) != 1 || crypt.Digest(mustRead(t, cached[0])) != crypt.Digest(published[version]) {
					t.Fatal(stage, "cargo fetch", request, err, out)
				}
			}
		}}.run(f)
}

func TestNuGetPackagesRetireRestoreAndCollectWithStockDotnet(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// The project's pinned SDK locally; the runner's stock SDK on CI.
	dotnet := filepath.Join(root, ".cache/cratectl-dotnet-sdk-10.0.403/install/dotnet")
	if _, err := os.Stat(dotnet); err != nil {
		if dotnet, err = exec.LookPath("dotnet"); err != nil {
			t.Fatal("stock dotnet is required; integration never silently skips", err)
		}
	}
	const tenant, repo, id = "nuget-life", "feed", "Cratectl.Lifecycle.Words"
	f := newReclaimProcesses(t, tenant)
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		// dotnet on macOS trusts only the system store, so the feed is plain
		// loopback HTTP, as in the other NuGet journeys.
		config := lifecycleFile(t, dir, "NuGet.Config", []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+f.url()+"/nuget/"+repo+
			`/index.json" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" /><add key="ClearTextPassword" value="`+token+`" /></cratectl></packageSourceCredentials></configuration>`))
		return lifecycleClient(t, dir, token, []string{"HOME=" + f.private, "TMPDIR=" + dir, "DOTNET_CLI_HOME=" + filepath.Join(f.private, "dotnet-home"), "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1",
			"NUGET_PACKAGES=" + filepath.Join(dir, "packages"), "NUGET_HTTP_CACHE_PATH=" + filepath.Join(dir, "http-cache"), "NUGET_API_KEY=" + token, "MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0"},
			dotnet, append(args, "--configfile", config)...)
	}
	path := func(version string) string { return store.NuGetPath(strings.ToLower(id), version) }
	packages := map[string][]byte{}
	hostedLifecycle{tenant: tenant, format: "nuget", repo: repo, loopback: true, held: []string{path("1.0.0")},
		publish: func() (map[string][]byte, []string) {
			files := map[string][]byte{}
			for _, version := range []string{"1.0.0", "2.0.0"} {
				packages[version] = nugetPackage(t, id, version, "", "words "+version+"\n")
				files[path(version)] = packages[version]
				dir := t.TempDir()
				if out, err := run(f.admin, dir, "nuget", "push", lifecycleFile(t, dir, id+"."+version+".nupkg", packages[version]), "--source", "cratectl", "--no-symbols"); err != nil {
					t.Fatal("dotnet nuget push", version, err, out)
				}
			}
			return files, []string{path("1.0.0")}
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			for request, version := range map[string]string{"*": "2.0.0", "[1.0.0]": "1.0.0"} {
				dir := t.TempDir()
				project := lifecycleFile(t, dir, "Owned.csproj", []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>`+
					`<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><PackageReference Include="`+id+`" Version="`+request+`" /></ItemGroup></Project>`))
				out, err := run(reader, dir, "restore", project, "--packages", filepath.Join(dir, "restored"), "--no-http-cache", "--force", "--verbosity", "minimal")
				if version == "1.0.0" && !visible {
					if err == nil || !strings.Contains(out, "NU1102") {
						t.Fatal(stage, "dotnet restored a retired version", err, out)
					}
					continue
				}
				key := strings.ToLower(id)
				if err != nil || !bytes.Equal(mustRead(t, filepath.Join(dir, "restored", key, version, key+"."+version+".nupkg")), packages[version]) {
					t.Fatal(stage, "dotnet restore", request, err, out)
				}
			}
		}}.run(f)
}

func TestComposerPackagesRetireRestoreAndCollectWithStockComposer(t *testing.T) {
	composer, err := exec.LookPath("composer")
	if err != nil {
		t.Fatal("stock composer is required; integration never silently skips", err)
	}
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("stock php is required; integration never silently skips", err)
	}
	const tenant, repo, name = "composer-life", "php", "cratectl/lifecycle"
	f := newReclaimProcesses(t, tenant)
	path := func(version string) string { return "dist/" + name + "/" + version + ".zip" }
	files, old := map[string][]byte{}, []string{path("1.0.0")}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		files[path(version)] = composerArchive(t, name, version, "", "Words "+version+".\n")
	}
	hostedLifecycle{tenant: tenant, format: "composer", repo: repo, held: old,
		publish: func() (map[string][]byte, []string) {
			publishWithCurl(f, "/composer/"+repo+"/", files, old)
			return files, old
		},
		check: func(stage string, visible bool, reader string) {
			t.Helper()
			auth, _ := json.Marshal(map[string]any{"http-basic": map[string]any{strings.TrimPrefix(f.url(), "https://"): map[string]string{"username": "token", "password": reader}}})
			for constraint, version := range map[string]string{"*": "2.0.0", "1.0.0": "1.0.0"} {
				dir := t.TempDir()
				project, _ := json.Marshal(map[string]any{"name": "cratectl/lifecycle-consumer", "require": map[string]string{name: constraint},
					"repositories": []any{map[string]string{"type": "composer", "url": f.url() + "/composer/" + repo + "/"}, map[string]bool{"packagist.org": false}},
					"config":       map[string]any{"preferred-install": "dist", "allow-plugins": false}})
				lifecycleFile(t, dir, "composer.json", project)
				out, err := lifecycleClient(t, dir, reader, []string{"HOME=" + dir, "COMPOSER_HOME=" + filepath.Join(dir, "home"), "COMPOSER_CACHE_DIR=" + filepath.Join(dir, "cache"), "COMPOSER_CAFILE=" + f.ca, "COMPOSER_AUTH=" + string(auth)},
					php, composer, "--no-interaction", "--no-ansi", "--no-scripts", "--no-plugins", "update", "--prefer-dist", "--no-progress", "--no-autoloader")
				if version == "1.0.0" && !visible {
					if err == nil || !strings.Contains(out, name) {
						t.Fatal(stage, "composer installed a retired version", err, out)
					}
					continue
				}
				if err != nil || string(mustRead(t, filepath.Join(dir, "vendor", name, "src/owned.txt"))) != "Words "+version+".\n" {
					t.Fatal(stage, "composer update", constraint, err, out)
				}
			}
		}}.run(f)
}
