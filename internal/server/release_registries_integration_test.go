//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/tfprovider"
)

// A release of Cargo crates: stock cargo publishes a crate and a dependent
// one to a hosted build registry over HTTPS. Before promotion the stage's
// registry cannot resolve them; promotion records both there, and stock
// cargo fetches the dependent graph from the stage with the published
// bytes. The crates bring their owners, so stock cargo lists the publisher
// at the stage and a writer who does not own them cannot publish another
// version there. A crate already spelled differently at the stage keeps the
// release from being promoted.
func TestReleasesPromoteCargoCratesWithStockCargo(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	// The project's pinned cargo locally; the runner's stock cargo on CI.
	toolchain := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin")
	cargoCLI := filepath.Join(toolchain, "cargo")
	if _, err := os.Stat(cargoCLI); err != nil {
		if cargoCLI, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
		toolchain = filepath.Dir(cargoCLI)
	}
	rustup := os.Getenv("RUSTUP_HOME")
	if home, err := os.UserHomeDir(); rustup == "" && err == nil {
		rustup = filepath.Join(home, ".rustup")
	}
	if _, err := os.Stat(rustup); err != nil {
		rustup = ""
	}
	const builds, prod = "crates-builds", "crates-prod"
	f, done := newReleaseFixtureWith(t, "cargo-releases", "cargo", builds, prod, true)
	defer done()
	p := f.p
	private := t.TempDir()
	homes := 0
	home := func(repo, token string) []string {
		t.Helper()
		homes++
		dir := filepath.Join(private, "cargo-home", strconv.Itoa(homes))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		index, _ := json.Marshal("sparse+" + p.base + "/cargo/" + repo + "/index/")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		env := []string{"PATH=" + toolchain + ":/usr/bin:/bin", "HOME=" + private, "CARGO_HOME=" + dir, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token,
			"CARGO_HTTP_CAINFO=" + p.caFile, "CARGO_TERM_COLOR=never", "NO_PROXY=*", "no_proxy=*"}
		// The runner's cargo is rustup's proxy, which finds its toolchains
		// under the original home rather than this private one.
		if rustup != "" {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		return env
	}
	run := func(env []string, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cargoCLI, args...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := run(home(builds, ""), private, "--version")
	t.Logf("stock %s", strings.TrimSpace(version))
	project := func(name, version, dependency string) string {
		dir := filepath.Join(private, "src", name+"-"+version)
		if err := os.MkdirAll(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		manifest := "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl release fixture\"\n" + dependency
		if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(manifest), 0600); err != nil || os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte("// Inert release fixture.\n"), 0600) != nil {
			t.Fatal("crate source", err)
		}
		return dir
	}
	publish := func(repo, token, name, version, dependency string) ([]byte, string, error) {
		t.Helper()
		dir := project(name, version, dependency)
		out, err := run(append(home(repo, token), "CARGO_TARGET_DIR="+filepath.Join(dir, "target")), dir, "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify")
		if err != nil {
			return nil, out, err
		}
		packaged, _ := filepath.Glob(filepath.Join(dir, "target", "package", "*", name+"-"+version+".crate"))
		if direct := filepath.Join(dir, "target", "package", name+"-"+version+".crate"); len(packaged) == 0 {
			packaged = []string{direct}
		}
		return mustRead(t, packaged[0]), out, nil
	}
	crates := map[string][]byte{}
	for _, c := range [][2]string{{"release-words", ""}, {"release-greeter", "[dependencies]\nrelease-words = { version = \"1.0.0\", registry = \"cratectl\" }\n"}} {
		raw, out, err := publish(builds, f.builder, c[0], "1.0.0", c[1])
		if err != nil {
			t.Fatal("cargo publish to the build registry", c[0], err, out)
		}
		crates[c[0]] = raw
	}
	paths := []string{}
	for _, name := range []string{"release-words", "release-greeter"} {
		path, err := cargo.ArtifactPath(name, "1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	created := f.release("crates", "1.0.0", paths...)
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	app := project("app", "0.1.0", "[dependencies]\nrelease-greeter = { version = \"1.0.0\", registry = \"cratectl\" }\n")
	fetch := func() (string, string, error) {
		env := home(prod, f.reader)
		_ = os.Remove(filepath.Join(app, "Cargo.lock"))
		out, err := run(env, app, "fetch")
		return strings.TrimPrefix(env[2], "CARGO_HOME="), out, err
	}
	if _, out, err := fetch(); err == nil {
		t.Fatal("the stage resolved crates before promotion", out)
	}
	f.promote("crates", "1.0.0")
	cargoHome, out, err := fetch()
	if err != nil {
		t.Fatal("cargo fetch from the stage", err, out)
	}
	for name, raw := range crates {
		matches, _ := filepath.Glob(filepath.Join(cargoHome, "registry", "cache", "*", name+"-1.0.0.crate"))
		if len(matches) != 1 || !bytes.Equal(mustRead(t, matches[0]), raw) {
			t.Fatal("fetched crate differs from the published one", name, matches)
		}
	}

	// The crates' owners came with them. Listing owners takes write access.
	if out, err := run(home(prod, f.builder), private, "owner", "--list", "--registry", "cratectl", "release-words"); err != nil || !strings.Contains(out, "cargo-releases-builder") {
		t.Fatal("cargo owner --list at the stage", err, out)
	}
	if _, out, err := publish(prod, f.qa, "release-words", "1.0.1", ""); err == nil {
		t.Fatal("a writer who does not own the crate published to the stage", out)
	}

	// A crate the stage already spells differently is not promoted.
	if _, out, err := publish(prod, f.qa, "release_tools", "1.0.0", ""); err != nil {
		t.Fatal("cargo publish to the stage", err, out)
	}
	if _, out, err := publish(builds, f.builder, "release-tools", "2.0.0", ""); err != nil {
		t.Fatal("cargo publish to the build registry", err, out)
	}
	tools, _ := cargo.ArtifactPath("release-tools", "2.0.0")
	f.release("tools", "2.0.0", tools)
	if code, out := f.call(f.qa, "POST", "/api/v1/releases/tools/2.0.0/approvals", `{"stage": "prod", "decision": "approve", "reason": "checked"}`); code != 200 {
		t.Fatal("approve", code, out)
	}
	if code, out := f.call(f.builder, "POST", "/api/v1/releases/tools/2.0.0/promote", `{"stage": "prod"}`); code != 409 || !strings.Contains(out, "differently") {
		t.Fatal("promoted a crate the stage spells differently", code, out)
	}
	if out, err := run(home(prod, f.reader), private, "search", "--registry", "cratectl", "release"); err != nil || strings.Contains(out, "release-tools") || !strings.Contains(out, "release_tools") {
		t.Fatal("cargo search at the stage after the refused promotion", err, out)
	}
}

// A release of NuGet packages: stock dotnet pushes a package and a dependent
// one to a hosted build feed. Before promotion the stage's feed
// cannot restore them; promotion records both there, and stock dotnet
// restores the dependent graph from the stage with the pushed bytes.
func TestReleasesPromoteNuGetPackagesWithStockDotnet(t *testing.T) {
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
	const builds, prod = "nuget-builds", "nuget-prod"
	// dotnet on macOS trusts only the system store, so the feeds are served
	// over loopback HTTP, as in the other NuGet journeys.
	f, done := newReleaseFixture(t, "nuget-releases", "nuget", builds, prod)
	defer done()
	p := f.p
	const app, dependency = "Cratectl.Release.Application", "Cratectl.Release.Dependency"
	private := t.TempDir()
	env := []string{"PATH=" + filepath.Dir(dotnet) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "DOTNET_CLI_HOME=" + filepath.Join(private, "home"),
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1", "NUGET_PACKAGES=" + filepath.Join(private, "packages"),
		"NUGET_HTTP_CACHE_PATH=" + filepath.Join(private, "http-cache"), "NUGET_AUDIT_MODE=direct", "NO_PROXY=*", "no_proxy=*",
		"MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0"}
	run := func(dir string, extra []string, args ...string) (string, error) {
		var out bytes.Buffer
		cmd := exec.Command(dotnet, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr, cmd.Env = dir, &out, &out, append(append([]string{}, env...), extra...)
		err := cmd.Run()
		return out.String(), err
	}
	configFor := func(repo, token string) string {
		dir := filepath.Join(private, "config-"+repo+"-"+token[:8])
		path := filepath.Join(dir, "NuGet.Config")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+p.base+"/nuget/"+repo+"/index.json"+
			`" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" /><add key="ClearTextPassword" value="`+
			token+`" /></cratectl></packageSourceCredentials></configuration>`), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	packages := map[string][]byte{
		dependency: nugetPackage(t, dependency, "1.0.0", "", "Released dependency.\n"),
		app:        nugetPackage(t, app, "1.0.0", dependency, "Released application.\n"),
	}
	for _, id := range []string{dependency, app} {
		file := filepath.Join(private, id+".1.0.0.nupkg")
		if err := os.WriteFile(file, packages[id], 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := run(private, []string{"NUGET_API_KEY=" + f.builder}, "nuget", "push", file, "--source", "cratectl", "--configfile", configFor(builds, f.builder), "--no-symbols"); err != nil {
			t.Fatal("dotnet nuget push to the build feed", id, err, out)
		}
	}
	created := f.release("dotnet", "1.0.0", store.NuGetPath(strings.ToLower(dependency), "1.0.0"), store.NuGetPath(strings.ToLower(app), "1.0.0"))
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	config := configFor(prod, f.reader)
	restores := 0
	restore := func() (string, error) {
		restores++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(restores))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		project := filepath.Join(dir, "Owned.csproj")
		if err := os.WriteFile(project, []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>`+
			`<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><PackageReference Include="`+app+`" Version="[1.0.0]" /></ItemGroup></Project>`), 0600); err != nil {
			t.Fatal(err)
		}
		packageRoot := filepath.Join(dir, "packages")
		out, err := run(dir, []string{"NUGET_HTTP_CACHE_PATH=" + filepath.Join(dir, "http-cache")}, "restore", project, "--configfile", config,
			"--packages", packageRoot, "--no-http-cache", "--force", "--verbosity", "minimal")
		if err != nil {
			return out, err
		}
		for id, data := range packages {
			key := strings.ToLower(id)
			got, readErr := os.ReadFile(filepath.Join(packageRoot, key, "1.0.0", key+".1.0.0.nupkg"))
			if readErr != nil || !bytes.Equal(got, data) {
				t.Fatal("restored package bytes", id, readErr)
			}
		}
		return out, nil
	}
	if out, err := restore(); err == nil {
		t.Fatal("the stage restored packages before promotion", out)
	}
	f.promote("dotnet", "1.0.0")
	if out, err := restore(); err != nil {
		t.Fatal("dotnet restore from the stage", err, out)
	}
}

// A release of Go modules: stock curl uploads a library and a dependent
// module to a hosted build proxy over HTTPS. A release that names each
// module's ZIP carries its go.mod and info too. Before promotion the stage
// cannot resolve them; promotion records all six representations there, and
// the stock go command resolves and runs a program through the stage as its
// GOPROXY.
func TestReleasesPromoteGoModulesWithStockGo(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	const builds, prod = "gomods-builds", "gomods-prod"
	f, done := newReleaseFixtureWith(t, "go-releases", "go", builds, prod, true)
	defer done()
	p := f.p
	private := t.TempDir()
	header := filepath.Join(private, "builder.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+f.builder+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const lib, app = "example.test/release/lib", "example.test/release/app"
	for module, data := range map[string][]byte{
		lib: goModuleZip(t, lib, "v1.0.0", "module "+lib+"\n\ngo 1.21\n", "lib.go", "package lib\n\n// Greeting is released.\nconst Greeting = \"Hello from a Go release\"\n"),
		app: goModuleZip(t, app, "v1.0.0", "module "+app+"\n\ngo 1.21\n\nrequire "+lib+" v1.0.0\n", "app.go",
			"package app\n\nimport \""+lib+"\"\n\n// Greet greets.\nfunc Greet() string { return lib.Greeting }\n"),
	} {
		file := filepath.Join(private, "upload.zip")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--cacert", p.caFile, "--output", "/dev/null", "--write-out", "%{http_code}",
			"--header", "@"+header, "--header", "X-Cratectl-Module-Time: 2026-12-18T10:00:00Z", "--upload-file", file,
			p.base+"/go/"+builds+"/"+module+"/@v/v1.0.0.zip")
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil || out.String() != "201" {
			t.Fatal("curl upload to the build proxy", module, err, out.String())
		}
	}
	created := f.release("modules", "1.0.0", lib+"/@v/v1.0.0.zip", app+"/@v/v1.0.0.zip")
	carried := map[string]bool{}
	for _, a := range created.Manifest {
		carried[a.Path] = a.EvidenceFor == ""
	}
	for _, module := range []string{lib, app} {
		for _, kind := range []string{"info", "mod", "zip"} {
			if !carried[module+"/@v/v1.0.0."+kind] {
				t.Fatal("the release does not carry", module, kind, created.Manifest)
			}
		}
	}
	if len(created.Manifest) != 6 {
		t.Fatal("release manifest", created.Manifest)
	}

	host := strings.TrimPrefix(p.base, "https://")
	hostname, _, _ := strings.Cut(host, ":")
	netrc := filepath.Join(private, "netrc")
	if err := os.WriteFile(netrc, []byte("machine "+host+" login token password "+f.reader+"\nmachine "+hostname+" login token password "+f.reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runs := 0
	resolve := func() (string, error) {
		runs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(runs))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"go.mod":  "module example.test/consumer\n\ngo 1.21\n\nrequire " + app + " v1.0.0\n",
			"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"" + app + "\"\n)\n\nfunc main() { fmt.Println(app.Greet()) }\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		var out, diagnostics bytes.Buffer
		cmd := exec.Command(goCLI, "run", "-mod=mod", ".")
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &diagnostics
		cmd.Env = []string{"PATH=" + filepath.Dir(goCLI) + ":/usr/bin:/bin", "HOME=" + private, "GOENV=off", "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "GOTELEMETRY=off",
			"GOPROXY=" + p.base + "/go/" + prod, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=off", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + p.caFile,
			"GOMODCACHE=" + filepath.Join(dir, "modcache"), "GOCACHE=" + filepath.Join(private, "gocache"), "GOPATH=" + filepath.Join(dir, "gopath"), "CGO_ENABLED=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		// The module cache is read-only by design; let TempDir remove it.
		_ = filepath.WalkDir(filepath.Join(dir, "modcache"), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr == nil && entry.IsDir() {
				_ = os.Chmod(path, 0700)
			}
			return nil
		})
		return out.String() + diagnostics.String(), err
	}
	if out, err := resolve(); err == nil {
		t.Fatal("the stage resolved modules before promotion", out)
	}
	f.promote("modules", "1.0.0")
	out, err := resolve()
	if err != nil || !strings.Contains(out, "Hello from a Go release") {
		t.Fatal("go run through the stage", err, out)
	}
}

// A release of Dart packages: stock dart publishes a package and a dependent
// one to a hosted build repository. Before promotion the stage cannot
// resolve them; promotion records both there, and stock dart resolves and
// runs a program against the stage.
func TestReleasesPromotePubPackagesWithStockDart(t *testing.T) {
	dart, err := exec.LookPath("dart")
	if err != nil {
		t.Fatal("stock dart is required; integration never silently skips", err)
	}
	const builds, prod = "dart-builds", "dart-prod"
	f, done := newReleaseFixture(t, "pub-releases", store.PubFormat, builds, prod)
	defer done()
	p := f.p
	hosted := func(repo string) string { return p.base + "/pub/" + repo }
	private := t.TempDir()
	run := func(repo, token, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(dart, append([]string{"--suppress-analytics"}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(dart) + ":/usr/bin:/bin", "HOME=" + private, "TMPDIR=" + private, "PUB_CACHE=" + filepath.Join(private, "pub-cache-"+repo),
			"PUB_HOSTED_URL=" + hosted(repo), "CRATECTL_PUB_TOKEN=" + token, "NO_PROXY=*", "no_proxy=*", "DART_SUPPRESS_ANALYTICS=true", "CI=true"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(repo, token, dir string, args ...string) string {
		t.Helper()
		out, err := run(repo, token, dir, args...)
		if err != nil {
			t.Fatal("dart", args, err, out)
		}
		return out
	}
	t.Logf("stock %s", strings.TrimSpace(must(builds, f.builder, private, "--version")))
	for _, repo := range []string{builds, prod} {
		must(repo, f.builder, private, "pub", "token", "add", hosted(repo), "--env-var", "CRATECTL_PUB_TOKEN")
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for name, body := range files {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil || os.WriteFile(filepath.Join(dir, name), []byte(body), 0600) != nil {
				t.Fatal("write", name, err)
			}
		}
	}
	for _, pkg := range []struct{ name, dependencies, library string }{
		{"words", "", "/// The salutation.\nString salutation() => 'Hello';\n"},
		{"greeter", "dependencies:\n  words: ^1.0.0\n", "import 'package:words/words.dart';\n\n/// Greets [name].\nString greet(String name) => '${salutation()}, $name from a release';\n"},
	} {
		dir := filepath.Join(private, "src", pkg.name)
		write(dir, map[string]string{
			"pubspec.yaml": "name: " + pkg.name + "\nversion: 1.0.0\ndescription: An owned cratectl qualification package that exercises release promotion.\n" +
				"repository: https://example.test/" + pkg.name + "\npublish_to: " + hosted(builds) + "\nenvironment:\n  sdk: ^3.0.0\n" + pkg.dependencies,
			"LICENSE":                   "Owned test fixture; no rights are granted.\n",
			"README.md":                 "# " + pkg.name + "\n\nAn owned cratectl qualification package.\n",
			"CHANGELOG.md":              "## 1.0.0\n\n- Qualification release.\n",
			"lib/" + pkg.name + ".dart": pkg.library,
		})
		if out := must(builds, f.builder, dir, "pub", "publish", "--force"); !strings.Contains(out, "Published") {
			t.Fatal("dart pub publish to the build repository", pkg.name, out)
		}
	}
	created := f.release("dart", "1.0.0", pubpkg.ArchivePath("words", "1.0.0"), pubpkg.ArchivePath("greeter", "1.0.0"))
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	app := filepath.Join(private, "app")
	write(app, map[string]string{
		"pubspec.yaml": "name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  greeter: ^1.0.0\n",
		"bin/app.dart": "import 'package:greeter/greeter.dart';\n\nvoid main() => print(greet('registry'));\n",
	})
	if out, err := run(prod, f.reader, app, "pub", "get"); err == nil {
		t.Fatal("the stage resolved packages before promotion", out)
	}
	f.promote("dart", "1.0.0")
	must(prod, f.reader, app, "pub", "get")
	if out := strings.TrimSpace(must(prod, f.reader, app, "run", "bin/app.dart")); out != "Hello, registry from a release" {
		t.Fatal("dart run against the stage", out)
	}
}

// A release of Ansible collections: stock ansible-galaxy builds and
// publishes a collection and a dependent one to a hosted build repository.
// Before promotion the stage cannot install them; promotion records both
// there, and stock ansible-galaxy installs the dependent collection and its
// dependency from the stage with the published files.
func TestReleasesPromoteAnsibleCollectionsWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	const builds, prod = "galaxy-builds", "galaxy-prod"
	f, done := newReleaseFixture(t, "galaxy-releases", store.AnsibleFormat, builds, prod)
	defer done()
	p := f.p
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	run := func(dir, repo, token string, args ...string) (string, error) {
		t.Helper()
		config := filepath.Join(private, "ansible-"+repo+"-"+token[:8]+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+p.base+"/ansible/"+repo+"/\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	work := filepath.Join(private, "work")
	artifacts := []string{}
	for _, c := range []struct{ name, dependencies, file, body string }{
		{"words", "{}", "files/words.txt", "hello\n"},
		{"greeter", "{demo.words: '>=1.0.0'}", "files/greeting.txt", "Hello from a release\n"},
	} {
		dir := filepath.Join(work, c.name)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: "+c.name+"\nversion: 1.0.0\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl "+c.name+" release proof\ndependencies: "+c.dependencies+"\n")
		write(filepath.Join(dir, "README.md"), "# demo."+c.name+"\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, c.file), c.body)
		out := filepath.Join(work, "built")
		if output, err := run(dir, builds, f.builder, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("ansible-galaxy collection build", c.name, err, output)
		}
		artifact := filepath.Join(out, galaxy.FileName("demo", c.name, "1.0.0"))
		if output, err := run(private, builds, f.builder, "collection", "publish", artifact); err != nil {
			t.Fatal("ansible-galaxy collection publish to the build repository", c.name, err, output)
		}
		artifacts = append(artifacts, galaxy.ArtifactPath("demo", c.name, "1.0.0"))
	}
	created := f.release("collections", "1.0.0", artifacts...)
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	installs := 0
	install := func() (string, string, error) {
		installs++
		dest := filepath.Join(private, "installed", strconv.Itoa(installs))
		out, err := run(private, prod, f.reader, "collection", "install", "-p", dest, "demo.greeter")
		return out, filepath.Join(dest, "ansible_collections", "demo"), err
	}
	if out, _, err := install(); err == nil {
		t.Fatal("the stage installed collections before promotion", out)
	}
	f.promote("collections", "1.0.0")
	out, root, err := install()
	if err != nil {
		t.Fatal("ansible-galaxy collection install from the stage", err, out)
	}
	for file, want := range map[string]string{"greeter/files/greeting.txt": "Hello from a release\n", "words/files/words.txt": "hello\n"} {
		if got, err := os.ReadFile(filepath.Join(root, file)); err != nil || string(got) != want {
			t.Fatal("installed collection file", file, err, string(got))
		}
	}
}

// A release of LuaRocks rocks: stock luarocks uploads a rock and a dependent
// one, signed with gpg, to a hosted build repository. A release that names
// each source rock carries its rockspec too, and each file's signature as
// its evidence (ADR 0209). Before promotion the stage cannot install them;
// promotion records all four files and their signatures there, and stock
// luarocks installs the dependent rock and its dependency from the stage,
// verifying both signatures, which stock Lua runs.
func TestReleasesPromoteLuaRocksWithStockLuaRocks(t *testing.T) {
	luarocks, err := exec.LookPath("luarocks")
	if err != nil {
		t.Fatal("stock luarocks is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("curl is required by stock luarocks; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required by luarocks --sign and --verify; integration never silently skips", err)
	}
	publisher, verifier, _ := luaRocksSigningKeys(t, gpg)
	const builds, prod = "rocks-builds", "rocks-prod"
	f, done := newReleaseFixture(t, "rocks-releases", store.LuaRocksFormat, builds, prod)
	defer done()
	p := f.p
	endpoint := func(repo string) string { return p.base + "/luarocks/" + repo }
	withToken := func(repo, token string) string {
		u, err := url.Parse(endpoint(repo))
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword("rocks", token)
		return u.String()
	}
	private := t.TempDir()
	home := filepath.Join(private, "home")
	if err := os.MkdirAll(filepath.Join(home, ".luarocks"), 0700); err != nil {
		t.Fatal(err)
	}
	configured := func(key string) string {
		cmd := exec.Command(luarocks, "config", key)
		cmd.Env = []string{"PATH=" + filepath.Dir(luarocks) + ":/usr/bin:/bin", "HOME=" + home}
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	luaVersion := configured("lua_version")
	lua := configured("variables.LUA")
	if lua == "" {
		lua = filepath.Join(configured("variables.LUA_BINDIR"), configured("lua_interpreter"))
	}
	if !regexp.MustCompile(`^5\.[1-9]$`).MatchString(luaVersion) || !filepath.IsAbs(lua) {
		t.Fatal("stock luarocks names no Lua interpreter; integration never silently skips", luaVersion, lua)
	}
	pathEnv := "PATH=" + strings.Join([]string{filepath.Dir(luarocks), filepath.Dir(lua), filepath.Dir(curl), filepath.Dir(gpg), "/usr/bin", "/bin"}, ":")
	runs := 0
	run := func(keyring, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		cache := filepath.Join(private, "cache", strconv.Itoa(runs))
		config := "variables = { WGET = " + luaString(filepath.Join(private, "no-wget")) + ", CURL = " + luaString(curl) + ", GPG = " + luaString(gpg) + " }\nlocal_cache = " + luaString(cache) + "\n"
		if err := os.WriteFile(filepath.Join(home, ".luarocks", "config-"+luaVersion+".lua"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(luarocks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + home, "GNUPGHOME=" + keyring, "TMPDIR=" + private, "XDG_CACHE_HOME=" + cache, "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	work := filepath.Join(private, "work")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ name, module, dependency string }{
		{"words", "return { punct = \"!\" }\n", ""},
		{"greeter", "local words = require(\"words\")\nreturn { greet = function() return \"Hello from a release\" .. words.punct end }\n", "words >= 1.0"},
	} {
		archive := filepath.Join(work, r.name+"-1.0.tar.gz")
		writeTarGz(t, archive, map[string]string{r.name + "-1.0/src/" + r.name + ".lua": r.module})
		dependencies := `"lua >= 5.1"`
		if r.dependency != "" {
			dependencies += `, "` + r.dependency + `"`
		}
		spec := filepath.Join(work, r.name+"-1.0-1.rockspec")
		if err := os.WriteFile(spec, []byte("package = \""+r.name+"\"\nversion = \"1.0-1\"\nsource = {\n   url = \"file://"+archive+"\",\n   dir = \""+r.name+"-1.0\",\n}\n"+
			"description = {\n   summary = \"cratectl "+r.name+" release proof\",\n   license = \"MIT\",\n}\ndependencies = {\n   "+dependencies+",\n}\n"+
			"build = {\n   type = \"builtin\",\n   modules = {\n      "+r.name+" = \"src/"+r.name+".lua\",\n   },\n}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := run(publisher, work, "upload", "--sign", "--server="+endpoint(builds), "--temp-key="+f.builder, spec); err != nil || !strings.Contains(out, "Done: "+endpoint(builds)+"/") {
			t.Fatal("luarocks upload --sign to the build repository", r.name, err, out)
		}
	}
	created := f.release("rocks", "1.0.0", "words-1.0-1.src.rock", "greeter-1.0-1.src.rock")
	evidenceFor := map[string]string{}
	for _, a := range created.Manifest {
		evidenceFor[a.Path] = a.EvidenceFor
	}
	want := map[string]string{"words-1.0-1.rockspec": "", "words-1.0-1.src.rock": "", "greeter-1.0-1.rockspec": "", "greeter-1.0-1.src.rock": ""}
	for file := range maps.Clone(want) {
		want[file+".asc"] = file
	}
	if !maps.Equal(evidenceFor, want) {
		t.Fatal("the release does not carry the rockspecs and every signature", created.Manifest)
	}
	trees := 0
	install := func() (string, string, error) {
		trees++
		tree := filepath.Join(private, "tree", strconv.Itoa(trees))
		out, err := run(verifier, private, "--tree="+tree, "install", "--verify", "--only-server="+withToken(prod, f.reader), "greeter")
		return tree, out, err
	}
	if _, out, err := install(); err == nil {
		t.Fatal("the stage installed rocks before promotion", out)
	}
	f.promote("rocks", "1.0.0")
	tree, out, err := install()
	if err != nil || strings.Count(out, "Good signature") < 2 {
		t.Fatal("luarocks install --verify from the stage", err, out)
	}
	cmd := exec.Command(lua, "-e", `package.path = os.getenv("CRATECTL_ROCK_TREE") .. "/share/lua/" .. os.getenv("CRATECTL_LUA_VERSION") .. "/?.lua"; io.write(require("greeter").greet())`)
	cmd.Env = []string{pathEnv, "HOME=" + home, "CRATECTL_ROCK_TREE=" + tree, "CRATECTL_LUA_VERSION=" + luaVersion, "LUA_PATH=", "LUA_CPATH="}
	if got, err := cmd.CombinedOutput(); err != nil || string(got) != "Hello from a release!" {
		t.Fatal("stock Lua runs the installed rocks", err, string(got))
	}
}

// A release of a Terraform module: a module archive is published to a hosted
// build registry. Before promotion stock OpenTofu (and Terraform when
// present) cannot initialize a configuration that uses it from the stage;
// promotion records it there, and the client initializes and applies the
// configuration through the stage's module registry.
func TestReleasesPromoteTerraformModulesWithStockOpenTofu(t *testing.T) {
	clients := iacClients(t)
	for _, client := range clients {
		version, err := exec.Command(client.path, "version").CombinedOutput()
		if err != nil {
			t.Fatal(client.name, "version", err, string(version))
		}
		t.Logf("stock %s", strings.SplitN(string(version), "\n", 2)[0])
	}
	const builds, prod = "infra-builds", "infra-prod"
	f, done := newReleaseFixture(t, "terraform-releases", store.TerraformFormat, builds, prod)
	defer done()
	p := f.p
	private := t.TempDir()
	archive := filepath.Join(private, "greeter.tar.gz")
	writeTarGz(t, archive, map[string]string{
		"main.tf":    "variable \"name\" {\n  type    = string\n  default = \"registry\"\n}\noutput \"greeting\" {\n  value = \"Hello, ${var.name}, from a release\"\n}\n",
		"README.md":  "# greeter\n",
		"outputs.tf": "output \"version\" {\n  value = \"1.0.0\"\n}\n",
	})
	if w := mavenHTTP(t, p.s, f.builder, "PUT", "/terraform/"+builds+"/v1/modules/example/greeter/null/1.0.0", string(mustRead(t, archive)), "Content-Type", "application/gzip"); w.Code != 201 {
		t.Fatal("publish the module to the build registry", w.Code, w.Body.String())
	}
	address, ok := tfmodule.ParseAddress("example", "greeter", "null")
	if !ok {
		t.Fatal("module address")
	}
	created := f.release("modules", "1.0.0", tfmodule.ArchivePath(address, "1.0.0"))
	if len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	host := strings.TrimPrefix(p.base, "http://")
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+p.base+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+f.reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inits := 0
	apply := func(client iacClient) (string, error) {
		inits++
		app := filepath.Join(private, "app-"+strconv.Itoa(inits))
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte("module \"greeter\" {\n  source  = \""+host+"/"+prod+
			"__example/greeter/null\"\n  version = \"~> 1.0\"\n}\noutput \"greeting\" {\n  value = module.greeter.greeting\n}\n"), 0600) != nil {
			t.Fatal("configuration", err)
		}
		out := ""
		for _, args := range [][]string{{"init", "-input=false", "-no-color"}, {"apply", "-auto-approve", "-input=false", "-no-color"}, {"output", "-raw", "greeting"}} {
			var buffer bytes.Buffer
			cmd := exec.Command(client.path, args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = app, &buffer, &buffer
			cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(client.path), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
				"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
			if err := cmd.Run(); err != nil {
				return buffer.String(), err
			}
			out = buffer.String()
		}
		return out, nil
	}
	for _, client := range clients {
		if out, err := apply(client); err == nil {
			t.Fatal(client.name, "initialized the stage's module before promotion", out)
		}
	}
	f.promote("modules", "1.0.0")
	for _, client := range clients {
		out, err := apply(client)
		if err != nil || out != "Hello, registry, from a release" {
			t.Fatal(client.name, "init and apply through the stage", err, out)
		}
	}
}

// A release of a Terraform provider version: a publisher-signed provider
// bundle for two platforms is published to a hosted build registry, whose
// name is the provider's namespace there. A release names only its
// SHA256SUMS and records the whole version. Before promotion stock OpenTofu
// (and Terraform when present) cannot install the provider from the stage;
// promotion records the same bytes under the stage's own namespace, and
// the client installs the provider from there, verifying the publisher's
// signature, and locks the zip digests the publisher signed. The stage's
// current release is verified at the moved paths.
func TestReleasesPromoteTerraformProvidersWithStockOpenTofu(t *testing.T) {
	clients := iacClients(t)
	for _, client := range clients {
		version, err := exec.Command(client.path, "version").CombinedOutput()
		if err != nil {
			t.Fatal(client.name, "version", err, string(version))
		}
		t.Logf("stock %s", strings.SplitN(string(version), "\n", 2)[0])
	}
	const builds, prod, kind, version = "providers-builds", "providers-prod", "widget", "1.0.0"
	f, done := newReleaseFixture(t, "provider-releases", store.TerraformFormat, builds, prod)
	defer done()
	p := f.p
	private := t.TempDir()
	created := time.Now().Add(-time.Hour).Truncate(time.Second)
	seed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	key, err := crypt.NewOpenPGPEd25519Fixture(seed(31), created, "cratectl release test publisher <provider@example.invalid>")
	if err != nil || key.AddSigningSubkey(seed(32), created) != nil {
		t.Fatal("publisher key", err)
	}
	// The host platform's zip carries an inert executable: installation
	// verifies and unpacks it but never runs it.
	other := "linux_amd64"
	if runtime.GOOS+"_"+runtime.GOARCH == other {
		other = "freebsd_amd64"
	}
	base := "terraform-provider-" + kind + "_" + version
	type file struct {
		name string
		body []byte
	}
	files := []file{{base + "_manifest.json", []byte(`{"version":1,"metadata":{"protocol_versions":["6.0"]}}`)}}
	zips := map[string][]byte{}
	for _, platform := range []string{runtime.GOOS + "_" + runtime.GOARCH, other} {
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		h := &zip.FileHeader{Name: "terraform-provider-" + kind + "_v" + version, Method: zip.Deflate}
		h.SetMode(0o755)
		entry, err := w.CreateHeader(h)
		if err == nil {
			_, err = entry.Write([]byte("inert provider placeholder for " + platform + "\n"))
		}
		if err != nil || w.Close() != nil {
			t.Fatal("provider zip", err)
		}
		zips[platform] = out.Bytes()
		files = append(files, file{base + "_" + platform + ".zip", out.Bytes()})
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.name, b.name) })
	var sums strings.Builder
	for _, f := range files {
		sums.WriteString(crypt.Digest(f.body) + "  " + f.name + "\n")
	}
	signature, err := key.DetachSign([]byte(sums.String()), created)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, file{base + "_SHA256SUMS", []byte(sums.String())}, file{base + "_SHA256SUMS.sig", signature}, file{tfprovider.KeyFile, key.PublicKey()})
	var bundle bytes.Buffer
	tw := tar.NewWriter(&bundle)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(f.body)
	}
	tw.Close()
	if w := mavenHTTP(t, p.s, f.builder, "PUT", "/terraform/"+builds+"/v1/providers/"+builds+"/"+kind+"/"+version, bundle.String(), "Content-Type", "application/x-tar"); w.Code != 201 {
		t.Fatal("publish the provider to the build registry", w.Code, w.Body.String())
	}
	source := tfprovider.Address{Namespace: builds, Type: kind}
	release := f.release("providers", version, tfprovider.FilePath(source, version, base+"_SHA256SUMS"))
	var recorded []string
	for _, a := range release.Manifest {
		recorded = append(recorded, a.Path)
	}
	var want []string
	for _, f := range files {
		want = append(want, tfprovider.FilePath(source, version, f.name))
	}
	slices.Sort(recorded)
	slices.Sort(want)
	if !slices.Equal(recorded, want) {
		t.Fatal("the release did not record the whole provider version", recorded, want)
	}
	host := strings.TrimPrefix(p.base, "http://")
	config := filepath.Join(private, "tofurc")
	if err := os.WriteFile(config, []byte("host \""+host+"\" {\n  services = {\n    \"providers.v1\" = \""+p.base+"/terraform/_/providers/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+f.reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	inits := 0
	install := func(client iacClient) (string, string, error) {
		inits++
		app := filepath.Join(private, "app-"+strconv.Itoa(inits))
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte("terraform {\n  required_providers {\n    "+kind+
			" = {\n      source  = \""+host+"/"+prod+"/"+kind+"\"\n      version = \""+version+"\"\n    }\n  }\n}\n"), 0600) != nil {
			t.Fatal("configuration", err)
		}
		var buffer bytes.Buffer
		cmd := exec.Command(client.path, "init", "-input=false", "-no-color")
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &buffer, &buffer
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(client.path), "HOME=" + private, "TMPDIR=" + private, "TF_CLI_CONFIG_FILE=" + config,
			"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		lock, _ := os.ReadFile(filepath.Join(app, ".terraform.lock.hcl"))
		return buffer.String(), string(lock), err
	}
	for _, client := range clients {
		if out, _, err := install(client); err == nil {
			t.Fatal(client.name, "installed the stage's provider before promotion", out)
		}
	}
	f.promote("providers", version)
	for _, client := range clients {
		out, lock, err := install(client)
		if err != nil {
			t.Fatal(client.name, "init through the stage", err, out)
		}
		if !strings.Contains(lock, `provider "`+host+"/"+prod+"/"+kind+`"`) || !strings.Contains(lock, `version     = "`+version+`"`) {
			t.Fatal(client.name, "lock file after init through the stage", lock)
		}
		for platform, body := range zips {
			if !strings.Contains(lock, `"zh:`+crypt.Digest(body)+`"`) {
				t.Fatal(client.name, "the lock file lacks the signed digest of", platform, lock)
			}
		}
		t.Logf("%s installed %s/%s/%s %s from the stage", client.name, host, prod, kind, version)
	}
	var status store.ReleaseStatus
	if code, out := f.call(f.reader, "GET", "/api/v1/releases/providers/stages/prod", ""); code != 200 || json.Unmarshal([]byte(out), &status) != nil ||
		status.Version != version || status.State != "verified" {
		t.Fatal("the stage's current provider release", code, out)
	}
}

// A release of Swift packages: stock SwiftPM publishes a package and a
// dependent one to a hosted build registry. Before promotion the stage
// cannot resolve them; promotion records both there, and stock SwiftPM
// resolves, builds and runs an application against the stage.
func TestReleasesPromoteSwiftPackagesWithStockSwiftPM(t *testing.T) {
	swift, err := exec.LookPath("swift")
	if err != nil {
		t.Fatal("stock swift is required; integration never silently skips", err)
	}
	const builds, prod = "swift-builds", "swift-prod"
	f, done := newReleaseFixture(t, "swift-releases", store.SwiftFormat, builds, prod)
	defer done()
	p := f.p
	registry := func(repo string) string { return p.base + "/swift/" + repo + "/" }
	private := t.TempDir()
	tokens := map[string]string{"builder": f.builder, "reader": f.reader}
	global := func(user string) []string {
		home := filepath.Join(private, "home", user)
		return []string{"--disable-keychain", "--netrc", "--netrc-file", filepath.Join(home, ".netrc"), "--config-path", filepath.Join(home, "config"),
			"--security-path", filepath.Join(home, "security"), "--cache-path", filepath.Join(home, "cache")}
	}
	runSwift := func(user, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(swift, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(swift), "HOME=" + filepath.Join(private, "home", user), "TMPDIR=" + filepath.Join(private, "tmp"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	// Stock login refuses a non-HTTPS registry URL, so write what login
	// records for a token credential, as the hosted Swift journey does.
	login := func(user, repo string) {
		t.Helper()
		home := filepath.Join(private, "home", user)
		config, err := json.Marshal(map[string]any{"version": 1,
			"registries":     map[string]any{"[default]": map[string]any{"url": registry(repo), "supportsAvailability": false}},
			"authentication": map[string]any{"127.0.0.1": map[string]any{"type": "token"}}})
		if err != nil || os.MkdirAll(filepath.Join(home, "config"), 0700) != nil || os.MkdirAll(filepath.Join(private, "tmp"), 0700) != nil ||
			os.WriteFile(filepath.Join(home, "config", "registries.json"), config, 0600) != nil ||
			os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine 127.0.0.1 login token password "+tokens[user]+"\n"), 0600) != nil {
			t.Fatal("registry credential configuration", err)
		}
	}
	write := func(dir string, files map[string]string) {
		t.Helper()
		for file, body := range files {
			path := filepath.Join(dir, file)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
				t.Fatal("package source", path, err)
			}
		}
	}
	login("builder", builds)
	if out, err := runSwift("builder", private, "--version"); err != nil {
		t.Fatal("swift --version", err, out)
	} else {
		t.Logf("stock %s", strings.SplitN(out, "\n", 2)[0])
	}
	for _, pkg := range []struct {
		id    string
		files map[string]string
	}{
		{"example.words", map[string]string{
			"Package.swift":             "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Words\", products: [.library(name: \"Words\", targets: [\"Words\"])], targets: [.target(name: \"Words\")])\n",
			"Sources/Words/Words.swift": "public let salutation = \"Hello\"\n",
		}},
		{"example.greeter", map[string]string{
			"Package.swift": "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Greeter\", products: [.library(name: \"Greeter\", targets: [\"Greeter\"])],\n  dependencies: [.package(id: \"example.words\", from: \"1.0.0\")],\n" +
				"  targets: [.target(name: \"Greeter\", dependencies: [.product(name: \"Words\", package: \"example.words\")])])\n",
			"Sources/Greeter/Greeter.swift": "import Words\npublic func greet(_ name: String) -> String { \"\\(salutation), \\(name), from a release\" }\n",
		}},
	} {
		dir := filepath.Join(private, "source", pkg.id)
		write(dir, pkg.files)
		scratch := filepath.Join(private, "scratch", pkg.id)
		if err := os.MkdirAll(scratch, 0700); err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{"package-registry"}, global("builder")...), "publish", pkg.id, "1.0.0", "--url", registry(builds), "--scratch-directory", scratch, "--allow-insecure-http")
		if out, err := runSwift("builder", dir, args...); err != nil {
			t.Fatal("swift package-registry publish to the build registry", pkg.id, err, out)
		}
	}
	paths := []string{}
	for _, name := range []string{"words", "greeter"} {
		id, ok := swiftpkg.ParseIdentity("example", name)
		if !ok {
			t.Fatal("identity", name)
		}
		paths = append(paths, swiftpkg.ArchivePath(id, "1.0.0"))
	}
	created := f.release("swift", "1.0.0", paths...)
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	login("reader", prod)
	apps := 0
	resolve := func() (string, string, error) {
		apps++
		app := filepath.Join(private, "app-"+strconv.Itoa(apps))
		write(app, map[string]string{
			"Package.swift":          "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"App\",\n  dependencies: [.package(id: \"example.greeter\", from: \"1.0.0\")],\n  targets: [.executableTarget(name: \"App\", dependencies: [.product(name: \"Greeter\", package: \"example.greeter\")])])\n",
			"Sources/App/main.swift": "import Greeter\nprint(greet(\"registry\"))\n",
		})
		out, err := runSwift("reader", app, append(append([]string{"package"}, global("reader")...), "resolve")...)
		return app, out, err
	}
	if _, out, err := resolve(); err == nil {
		t.Fatal("the stage resolved packages before promotion", out)
	}
	f.promote("swift", "1.0.0")
	app, out, err := resolve()
	if err != nil {
		t.Fatal("swift package resolve against the stage", err, out)
	}
	if out, err := runSwift("reader", app, append(append([]string{"run"}, global("reader")...), "App")...); err != nil || !strings.Contains(out, "Hello, registry, from a release") {
		t.Fatal("swift run against the stage", err, out)
	}
}

// releaseCRANClient lists the stage with stock R and downloads the
// application's recursive dependency graph without installing anything.
const releaseCRANClient = `
repo <- Sys.getenv("CRATECTL_CRAN_REPOSITORY")
token <- readLines(Sys.getenv("CRATECTL_CRAN_READER"), n = 1L)
hdr <- c(Authorization = paste("Bearer", token))
stopifnot(capabilities("libcurl"))
index <- utils::available.packages(repos = repo, type = "source", method = "libcurl", headers = hdr, fields = c("MD5sum", "Imports"))
app <- "CratectlReleaseApp"
stopifnot(app %in% rownames(index))
deps <- tools::package_dependencies(app, db = index, which = "Imports", recursive = TRUE)[[app]]
stopifnot(identical(deps, "Cratectl.ReleaseData"))
out <- utils::download.packages(c(app, deps), destdir = Sys.getenv("CRATECTL_CRAN_DOWNLOADS"), available = index, repos = repo,
                                type = "source", method = "libcurl", headers = hdr, quiet = TRUE)
stopifnot(nrow(out) == 2L)
cat("cratectl-downloaded\n")
`

// A release of CRAN packages: a source package and a dependent one are
// uploaded to a hosted build repository. Before promotion stock R cannot
// list them at the stage; promotion records both there, and stock R lists
// the stage, resolves the dependency graph and downloads both archives with
// the uploaded bytes.
func TestReleasesPromoteCRANPackagesWithStockR(t *testing.T) {
	rHome := stockRHome(t)
	rBinary := filepath.Join(rHome, "bin/exec/R")
	t.Logf("stock R %s at %s", stockRSeries(t, rHome), rHome)
	const builds, prod = "cran-builds", "cran-prod"
	f, done := newReleaseFixture(t, "cran-releases", "cran", builds, prod)
	defer done()
	p := f.p
	archives := map[string][]byte{
		"Cratectl.ReleaseData_2.2-0.tar.gz": cranSource(t, "Cratectl.ReleaseData", "2.2-0", "", "Owned released data.\n"),
		"CratectlReleaseApp_1.0.0.tar.gz":   cranSource(t, "CratectlReleaseApp", "1.0.0", "Cratectl.ReleaseData (>= 2.2-0)", "Owned released application.\n"),
	}
	paths := []string{}
	for file, data := range archives {
		if w := mavenHTTP(t, p.s, f.builder, "PUT", "/cran/"+builds+"/src/contrib/"+file, string(data)); w.Code != 201 {
			t.Fatal("upload to the build repository", file, w.Code, w.Body.String())
		}
		paths = append(paths, "src/contrib/"+file)
	}
	created := f.release("cran", "1.0.0", paths...)
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	private := t.TempDir()
	reader, driver := filepath.Join(private, "reader.token"), filepath.Join(private, "client.R")
	if err := os.WriteFile(reader, []byte(f.reader+"\n"), 0600); err != nil || os.WriteFile(driver, []byte(releaseCRANClient), 0600) != nil {
		t.Fatal("client files", err)
	}
	downloads := 0
	download := func() (string, error) {
		downloads++
		dir, home := filepath.Join(private, "downloads-"+strconv.Itoa(downloads)), filepath.Join(private, "home-"+strconv.Itoa(downloads))
		for _, d := range []string{dir, home} {
			if err := os.MkdirAll(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		cmd := exec.Command(rBinary, "--vanilla", "--slave", "--file="+driver)
		cmd.Dir, cmd.Stdout, cmd.Stderr = home, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C", "R_HOME=" + rHome, "R_SHARE_DIR=" + filepath.Join(rHome, "share"),
			"R_INCLUDE_DIR=" + filepath.Join(rHome, "include"), "R_DOC_DIR=" + filepath.Join(rHome, "doc"), "LD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"),
			"DYLD_LIBRARY_PATH=" + filepath.Join(rHome, "lib"), "R_DEFAULT_PACKAGES=utils,tools", "R_LIBS_USER=" + filepath.Join(home, "library"),
			"CRATECTL_CRAN_REPOSITORY=" + p.base + "/cran/" + prod, "CRATECTL_CRAN_READER=" + reader, "CRATECTL_CRAN_DOWNLOADS=" + dir}
		err := cmd.Run()
		if err == nil {
			for file, data := range archives {
				if got, readErr := os.ReadFile(filepath.Join(dir, file)); readErr != nil || !bytes.Equal(got, data) {
					t.Fatal("downloaded archive bytes", file, readErr)
				}
			}
		}
		return out.String(), err
	}
	if out, err := download(); err == nil {
		t.Fatal("stock R listed the stage's packages before promotion", out)
	}
	f.promote("cran", "1.0.0")
	if out, err := download(); err != nil || !strings.Contains(out, "cratectl-downloaded") {
		t.Fatal("stock R download from the stage", err, out)
	}
}

// A release of CocoaPods pods: a pod and a dependent one, each a source
// archive and a podspec, are published to a hosted build repository. A
// release that names each podspec carries its archive too. Before promotion
// stock pod install cannot resolve them from the stage; promotion records
// all four files there, and stock pod install resolves both from the stage.
func TestReleasesPromoteCocoaPodsWithStockPod(t *testing.T) {
	pod, ruby, gemHome := podTool(t)
	const builds, prod = "pods-builds", "pods-prod"
	f, done := newReleaseFixture(t, "pod-releases", store.CocoaPodsFormat, builds, prod)
	defer done()
	p := f.p
	for _, release := range []struct {
		name string
		deps map[string]string
	}{{"AcmeCore", nil}, {"AcmeKit", map[string]string{"AcmeCore": "~> 1.0"}}} {
		base := "/cocoapods/" + builds + "/pods/" + release.name + "/1.0.0/"
		if w := mavenHTTP(t, p.s, f.builder, "PUT", base+release.name+"-1.0.0.tar.gz", string(podArchive(t, release.name, "public let "+strings.ToLower(release.name)+"Version = \"1.0.0\"\n"))); w.Code != 201 {
			t.Fatal("archive", release.name, w.Code, w.Body.String())
		}
		if w := mavenHTTP(t, p.s, f.builder, "PUT", base+release.name+".podspec.json", string(podSpecJSON(release.name, "1.0.0", release.deps))); w.Code != 201 {
			t.Fatal("podspec", release.name, w.Code, w.Body.String())
		}
	}
	created := f.release("pods", "1.0.0", "pods/AcmeCore/1.0.0/AcmeCore.podspec.json", "pods/AcmeKit/1.0.0/AcmeKit.podspec.json")
	carried := map[string]bool{}
	for _, a := range created.Manifest {
		carried[a.Path] = a.EvidenceFor == ""
	}
	if len(created.Manifest) != 4 || !carried["pods/AcmeCore/1.0.0/AcmeCore-1.0.0.tar.gz"] || !carried["pods/AcmeKit/1.0.0/AcmeKit-1.0.0.tar.gz"] {
		t.Fatal("the release does not carry the archives", created.Manifest)
	}
	e := &podEnvironment{t: t, pod: pod, ruby: ruby, gemHome: gemHome, private: t.TempDir(), base: p.base}
	if out, err := e.install(p.base+"/cocoapods/"+prod+"/", f.reader, map[string]string{"AcmeKit": "~> 1.0"}); err == nil {
		t.Fatal("the stage resolved pods before promotion", out)
	}
	f.promote("pods", "1.0.0")
	lock, err := e.install(p.base+"/cocoapods/"+prod+"/", f.reader, map[string]string{"AcmeKit": "~> 1.0"})
	if err != nil || !strings.Contains(lock, "AcmeKit (1.0.0)") || !strings.Contains(lock, "AcmeCore (1.0.0)") {
		t.Fatal("pod install from the stage", err, lock)
	}
}

// A release of a Bazel module: a module version is published to a hosted
// build registry, and a deploy property is set on its archive. Before
// promotion stock Bazel cannot build against the stage's registry;
// promotion records the archive there with its property, and stock Bazel
// builds a consumer of the module against the stage.
func TestReleasesPromoteBazelModulesWithStockBazel(t *testing.T) {
	const builds, prod = "bzl-builds", "bzl-prod"
	f, done := newReleaseFixture(t, "bazel-releases", store.BazelFormat, builds, prod)
	defer done()
	p := f.p
	module := newBazelFixture(t, p, builds, "")
	properties := `{"path": "` + module.archive + `", "properties": {"build.number": "42"}}`
	if code, out := f.call(f.builder, "PUT", "/api/v1/repositories/"+builds+"/properties", properties); code != 200 {
		t.Fatal("set the archive's properties", code, out)
	}
	created := f.release("modules", "1.0.0", module.archive)
	if len(created.Manifest) != 1 {
		t.Fatal("release manifest", created.Manifest)
	}
	stage := *module
	stage.registry = p.base + "/bazel/" + prod + "/"
	if out, err := stage.build(f.reader); err == nil {
		t.Fatal("stock Bazel built against the stage before promotion", out)
	}
	f.promote("modules", "1.0.0")
	if got, err := stage.build(f.reader); err != nil || got != bazelGreeting {
		t.Fatal("stock Bazel build against the stage", err, got)
	}
	code, out := f.call(f.reader, "GET", "/api/v1/repositories/"+prod+"/properties?path="+url.QueryEscape(module.archive), "")
	var got struct {
		Properties map[string]string `json:"properties"`
	}
	if code != 200 || json.Unmarshal([]byte(out), &got) != nil || got.Properties["build.number"] != "42" {
		t.Fatal("the stage's archive lacks the promoted property", code, out)
	}
}

// A release of Chef cookbooks: a cookbook and a dependent one are published
// to a hosted build Supermarket. Before promotion stock Berkshelf cannot
// install them from the stage; promotion records both there, and stock
// Berkshelf installs the dependent cookbook and its dependency from the
// stage.
func TestReleasesPromoteChefCookbooksWithStockBerkshelf(t *testing.T) {
	const builds, prod = "chef-builds", "chef-prod"
	f, done := newReleaseFixture(t, "chef-releases", store.ChefFormat, builds, prod)
	defer done()
	p := f.p
	cookbooks := newChefFixture(t, p, builds, "")
	created := f.release("cookbooks", "1.0.0", "cookbooks/base/1.0.0/base-1.0.0.tar.gz", "cookbooks/app/1.2.0/app-1.2.0.tar.gz")
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	stage := p.base + "/chef/" + prod
	if got, err := cookbooks.install(f.reader, stage); err == nil {
		t.Fatal("stock Berkshelf installed from the stage before promotion", got)
	}
	f.promote("cookbooks", "1.0.0")
	if got, err := cookbooks.install(f.reader, stage); err != nil || got != chefMotd {
		t.Fatal("berks install from the stage", err, got)
	}
}

// A release of Conan packages: stock conan creates a recipe and a dependent
// one with their binary packages and uploads both to a hosted build
// repository. A release that names each package revision's manifest carries
// the rest of that revision and its recipe revision, with the digests their
// manifests bound. Before promotion stock conan cannot install from the
// stage; promotion records every file there, and stock conan installs the
// dependent package and its dependency from the stage.
func TestReleasesPromoteConanPackagesWithStockConan(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	const builds, prod = "cpp-builds", "cpp-prod"
	f, done := newReleaseFixture(t, "conan-releases", store.ConanFormat, builds, prod)
	defer done()
	p := f.p
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	// Each client has its own Conan home with one remote and one fixed
	// profile: the recipes declare no settings, so every platform yields the
	// same package IDs.
	type client struct{ home, token string }
	newClient := func(name, token, repo string) client {
		t.Helper()
		c := client{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		write(filepath.Join(c.home, "remotes.json"), `{"remotes": [{"name": "cratectl", "url": "`+p.base+"/conan/"+repo+`", "verify_ssl": true}]}`)
		return c
	}
	run := func(c client, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + c.home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + c.token}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(c client, dir string, args ...string) string {
		t.Helper()
		out, err := run(c, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	publisher := newClient("publisher", f.builder, builds)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))
	recipes := filepath.Join(private, "recipes")
	write(filepath.Join(recipes, "words", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os
class Words(ConanFile):
    name = "words"
    version = "1.0"
    def package(self):
        save(self, os.path.join(self.package_folder, "share", "words.txt"), "hello\n")
`)
	write(filepath.Join(recipes, "greeter", "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os
class Greeter(ConanFile):
    name = "greeter"
    version = "1.0"
    requires = "words/1.0"
    def package(self):
        save(self, os.path.join(self.package_folder, "share", "greeting.txt"), "Hello from a release\n")
`)
	must(publisher, recipes, "create", "words")
	must(publisher, recipes, "create", "greeter")
	if out, err := run(publisher, private, "upload", "*", "-r", "cratectl", "--confirm"); err != nil || !strings.Contains(out, "Uploading recipe 'words/1.0") {
		t.Fatal("conan upload to the build repository", err, out)
	}
	// Each package revision's manifest names the release entry.
	manifests := []string{}
	for _, name := range []string{"words", "greeter"} {
		var listed map[string]map[string]struct {
			Revisions map[string]struct {
				Packages map[string]struct {
					Revisions map[string]any `json:"revisions"`
				} `json:"packages"`
			} `json:"revisions"`
		}
		if err := json.Unmarshal([]byte(must(publisher, private, "list", name+"/1.0#*:*#*", "--format=json")), &listed); err != nil {
			t.Fatal("conan list", err)
		}
		ref, _ := conanpkg.ParseReference(name, "1.0", "_", "_")
		for _, refs := range listed {
			for rrev, recipe := range refs[name+"/1.0"].Revisions {
				for pid, pkg := range recipe.Packages {
					for prev := range pkg.Revisions {
						manifests = append(manifests, conanpkg.PackagePath(ref, rrev, pid, prev, conanpkg.ManifestFile))
					}
				}
			}
		}
	}
	if len(manifests) != 2 {
		t.Fatal("local package revisions", manifests)
	}
	created := f.release("conan", "1.0.0", manifests...)
	recipeFiles, packageFiles := 0, 0
	for _, a := range created.Manifest {
		if l, ok := conanpkg.ParsePath(a.Path); !ok || a.EvidenceFor != "" {
			t.Fatal("release entry", a)
		} else if l.PackageID == "" {
			recipeFiles++
		} else {
			packageFiles++
		}
	}
	// Each package revision: conaninfo.txt, conan_package.tgz and its
	// manifest; each recipe revision, which exports nothing: conanfile.py
	// and its manifest.
	if packageFiles != 6 || recipeFiles != 4 {
		t.Fatal("the release does not carry whole revisions", recipeFiles, packageFiles, created.Manifest)
	}
	consumers := 0
	install := func() (client, string, error) {
		consumers++
		c := newClient("consumer-"+strconv.Itoa(consumers), f.reader, prod)
		out, err := run(c, private, "install", "--requires=greeter/1.0", "-r", "cratectl")
		return c, out, err
	}
	if _, out, err := install(); err == nil {
		t.Fatal("the stage installed packages before promotion", out)
	}
	f.promote("conan", "1.0.0")
	c, out, err := install()
	if err != nil {
		t.Fatal("conan install from the stage", err, out)
	}
	for name, file := range map[string]string{"greeter/1.0": "greeting.txt", "words/1.0": "words.txt"} {
		var listed map[string]map[string]struct {
			Revisions map[string]struct {
				Packages map[string]any `json:"packages"`
			} `json:"revisions"`
		}
		if err := json.Unmarshal([]byte(must(c, private, "list", name+"#*:*", "--format=json")), &listed); err != nil {
			t.Fatal("conan list in the consumer's cache", err)
		}
		found := ""
		for _, refs := range listed {
			for _, recipe := range refs[name].Revisions {
				for pid := range recipe.Packages {
					found = strings.TrimSpace(must(c, private, "cache", "path", name+":"+pid))
				}
			}
		}
		if raw, err := os.ReadFile(filepath.Join(found, "share", file)); found == "" || err != nil || len(raw) == 0 {
			t.Fatal("installed package file", name, found, err)
		}
	}
}

// A release of Puppet modules: a module and a dependent one are published to
// a hosted build Forge. Before promotion stock Puppet (OpenVox) cannot
// install them from the stage; promotion records both there, and stock
// Puppet installs the dependent module and its dependency from the stage.
func TestReleasesPromotePuppetModulesWithStockPuppet(t *testing.T) {
	const builds, prod = "forge-builds", "forge-prod"
	f, done := newReleaseFixture(t, "puppet-releases", store.PuppetFormat, builds, prod)
	defer done()
	p := f.p
	modules := newPuppetFixture(t, p, builds, "")
	created := f.release("modules", "1.0.0", "v3/files/acme-base-1.0.0.tar.gz", "v3/files/acme-motd-1.2.0.tar.gz")
	if len(created.Manifest) != 2 {
		t.Fatal("release manifest", created.Manifest)
	}
	stage := p.base + "/puppet/" + prod
	if got, err := modules.install(f.reader, stage); err == nil {
		t.Fatal("stock Puppet installed from the stage before promotion", got)
	}
	f.promote("modules", "1.0.0")
	if got, err := modules.install(f.reader, stage); err != nil || got != puppetMotd {
		t.Fatal("puppet module install from the stage", err, got)
	}
}
