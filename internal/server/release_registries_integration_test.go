//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/store"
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
