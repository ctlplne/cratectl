//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"golang.org/x/mod/module"
)

// accessJourney takes one format through its access rules with a stock
// client. Every publication has the same name and version, so that only the
// tenant and the text tell them apart.
type accessJourney struct {
	format   string
	loopback bool
	// publish stores version 1.0.0 with the given text.
	publish func(token, repo, text string) (output string, err error)
	// fetch reads version 1.0.0 from a repository or group into fresh caches
	// and returns its text, or "" if the client was refused.
	fetch func(token, endpoint string) (text, output string)
	// governs reports the artifact that a decision about the version names.
	governs func(path string) bool
	// serve starts the daemon in a way of its own, if set.
	serve func(label string) *exec.Cmd
}

// A reader and a stranger cannot publish, and a stranger reads neither the
// repository nor its group, which anybody may open. Another tenant's equal
// name, repository and version stay apart. A denial, the withdrawal of a
// grant and the end of a credential refuse the client through both, also
// after the daemon was killed, and only those can be undone that should be.
func (a accessJourney) run(f *reclaimProcesses, tenant string) {
	t := f.t
	t.Helper()
	label, serve := 0, f.serveTLS
	if a.loopback {
		serve = f.serve
	}
	if a.serve != nil {
		serve = a.serve
	}
	start := func() func() {
		label++
		daemon := serve(a.format + "-access-" + string(rune('a'+label)))
		return func() { stopProcess(t, daemon) }
	}
	kill := start()
	const own, other = "the first tenant's words", "the other tenant's words"
	callAs := func(token, method, path, key string, body any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(t.Context(), method, f.url()+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", a.format+"-access-"+key)
		}
		w, err := f.client(30 * time.Second).Do(r)
		if err != nil {
			t.Fatal(method, path, err)
		}
		defer w.Body.Close()
		out, _ := io.ReadAll(io.LimitReader(w.Body, 1<<20))
		return w.StatusCode, out
	}
	keys := 0
	must := func(token, method, path string, body any) []byte {
		t.Helper()
		keys++
		code, out := callAs(token, method, path, "change-"+string(rune('a'+keys)), body)
		if code/100 != 2 {
			t.Fatal(method, path, code, string(out))
		}
		return out
	}
	foreign := grantActor(t, f.database.OwnerDSN, tenant+"-other", "operator", "admin")
	for _, admin := range []string{f.admin, foreign} {
		must(admin, "POST", "/api/v1/repositories", store.Repository{Name: "libs", Format: a.format, Mode: "hosted", Access: "restricted"})
		must(admin, "POST", "/api/v1/repositories", store.Repository{Name: "all", Format: a.format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"libs"}}})
	}
	writer := grantActor(t, f.database.OwnerDSN, tenant, "writer", "writer")
	reader := grantActor(t, f.database.OwnerDSN, tenant, "reader", "reader")
	stranger := grantActor(t, f.database.OwnerDSN, tenant, "stranger", "writer")
	grant := func(actor string, read, write bool) {
		t.Helper()
		must(f.admin, "PUT", "/api/v1/repositories/libs/grants", map[string]any{"actor": actor, "read": read, "write": write})
	}
	grant("writer", true, true)
	grant("reader", true, false)
	expect := func(stage, token, want string, endpoints ...string) {
		t.Helper()
		for _, endpoint := range endpoints {
			if got, out := a.fetch(token, endpoint); got != want {
				t.Fatalf("%s: %s through %s gave %q, want %q\n%s", stage, a.format, endpoint, got, want, out)
			}
		}
	}
	for who, token := range map[string]string{"a reader": reader, "a stranger": stranger} {
		if out, err := a.publish(token, "libs", "intruder"); err == nil {
			t.Fatal(who, "published", out)
		}
	}
	expect("refused publications", f.admin, "", "libs", "all")
	for text, token := range map[string]string{own: writer, other: foreign} {
		if out, err := a.publish(token, "libs", text); err != nil {
			t.Fatal("publish", text, err, out)
		}
	}
	expect("a reader", reader, own, "libs", "all")
	expect("a stranger", stranger, "", "libs", "all")
	expect("the other tenant", foreign, other, "libs", "all")

	var listed struct {
		Items []store.Artifact `json:"items"`
	}
	if code, out := callAs(f.admin, "GET", "/api/v1/repositories/libs/artifacts?limit=100", "", nil); code != 200 || json.Unmarshal(out, &listed) != nil {
		t.Fatal("list artifacts", code, string(out))
	}
	governed := []store.Artifact{}
	for _, artifact := range listed.Items {
		if a.governs(artifact.Path) {
			governed = append(governed, artifact)
		}
	}
	if len(governed) != 1 {
		t.Fatal("the version's artifact", listed.Items)
	}
	decide := func(decision string) {
		t.Helper()
		must(f.admin, "PUT", "/api/v1/repositories/libs/decisions", map[string]string{"path": governed[0].Path, "digest": governed[0].Digest, "decision": decision})
	}
	decide("denied")
	expect("a denied version", reader, "", "libs", "all")
	expect("the other tenant's version beside it", foreign, other, "libs")
	kill()
	kill = start()
	expect("a denial after a kill", reader, "", "libs", "all")
	decide("allowed")
	expect("a version allowed again", reader, own, "libs", "all")

	grant("reader", false, false)
	expect("a withdrawn grant", reader, "", "libs", "all")
	kill()
	kill = start()
	expect("a withdrawn grant after a kill", reader, "", "libs", "all")
	grant("reader", true, false)
	expect("a grant given again", reader, own, "libs", "all")

	var credentials struct {
		Credentials []struct {
			ID    string `json:"id"`
			Actor string `json:"actor"`
		} `json:"credentials"`
	}
	if code, out := callAs(f.admin, "GET", "/api/v1/credentials?limit=100", "", nil); code != 200 || json.Unmarshal(out, &credentials) != nil {
		t.Fatal("list credentials", code, string(out))
	}
	ended := 0
	for _, c := range credentials.Credentials {
		if c.Actor == "reader" {
			must(f.admin, "POST", "/api/v1/credentials/"+c.ID+"/revoke", map[string]any{})
			ended++
		}
	}
	if ended != 1 {
		t.Fatal("the reader's credential", credentials)
	}
	expect("a revoked credential", reader, "", "libs", "all")
	kill()
	start()
	expect("a revoked credential after a kill", reader, "", "libs", "all")
	expect("the writer afterwards", writer, own, "libs", "all")
	expect("the other tenant afterwards", foreign, other, "libs", "all")
}

func TestMavenAccessRulesHoldAcrossKillsWithStockMaven(t *testing.T) {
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
	f := newReclaimProcesses(t, "maven-access")
	mirror := mavenCentralMirror(t, f.private)
	run := func(token, dir, local string, args ...string) (string, error) {
		t.Helper()
		settings := lifecycleFile(t, t.TempDir(), "settings.xml", []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+token+"</password></server></servers></settings>"))
		return lifecycleClient(t, dir, token, []string{"HOME=" + f.private, "JAVA_HOME=" + java, "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}, mvn,
			append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
	}
	tools := mavenTools(t, root, f.private, func(local string, args ...string) (string, error) { return run("unused", f.private, local, args...) })
	pom := func(artifact, rest string) []byte {
		return []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.access</groupId><artifactId>` + artifact + `</artifactId><version>1.0.0</version>` + rest + `</project>`)
	}
	accessJourney{format: "maven", loopback: true, governs: func(path string) bool { return strings.HasSuffix(path, ".jar") },
		publish: func(token, repo, text string) (string, error) {
			dir := t.TempDir()
			local := filepath.Join(dir, "local")
			if err := os.CopyFS(local, os.DirFS(tools)); err != nil {
				t.Fatal(err)
			}
			return run(token, dir, local, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-DrepositoryId=cratectl", "-Durl="+f.url()+"/r/"+repo+"/",
				"-DpomFile="+lifecycleFile(t, dir, "model.xml", pom("words", "")), "-Dfile="+lifecycleFile(t, dir, "main.jar", []byte(text)))
		},
		fetch: func(token, endpoint string) (string, string) {
			dir := t.TempDir()
			lifecycleFile(t, dir, "pom.xml", pom("app", `<packaging>pom</packaging><repositories><repository><id>cratectl</id><url>`+f.url()+`/r/`+endpoint+
				`/</url></repository><repository><id>central</id><url>https://repo.maven.apache.org/maven2</url><releases><enabled>false</enabled></releases></repository></repositories>`+
				`<dependencies><dependency><groupId>dev.cratectl.access</groupId><artifactId>words</artifactId><version>1.0.0</version></dependency></dependencies>`))
			local := filepath.Join(dir, "local")
			if err := os.CopyFS(local, os.DirFS(tools)); err != nil {
				t.Fatal(err)
			}
			out, err := run(token, dir, local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies", "-DoutputDirectory="+filepath.Join(dir, "lib"))
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(dir, "lib/words-1.0.0.jar"))), out
		}}.run(f, "maven-access")
}

func TestOCIAccessRulesHoldAcrossKillsWithStockORAS(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	f := newReclaimProcesses(t, "oci-access")
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		return lifecycleClient(t, dir, token, []string{"HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker")}, oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
	}
	image := func(endpoint string) string {
		return strings.TrimPrefix(f.url(), "http://") + "/" + endpoint + "/team/words:1.0.0"
	}
	accessJourney{format: "oci", loopback: true, governs: func(path string) bool { return strings.Contains(path, "/manifests/") },
		publish: func(token, repo, text string) (string, error) {
			dir := t.TempDir()
			lifecycleFile(t, dir, "words.txt", []byte(text))
			return run(token, dir, "push", image(repo), "words.txt:application/octet-stream")
		},
		fetch: func(token, endpoint string) (string, string) {
			dir := t.TempDir()
			out, err := run(token, dir, "pull", image(endpoint))
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(dir, "words.txt"))), out
		}}.run(f, "oci-access")
}

// accessClient publishes version 1.0.0 of a named package with a text, and
// fetches it again, or "" if the client was refused.
type accessClient struct {
	publish func(token, repo, name, text string) (string, error)
	fetch   func(token, endpoint, name string) (string, string)
}

func (c accessClient) of(name string) (func(token, repo, text string) (string, error), func(token, endpoint string) (string, string)) {
	return func(token, repo, text string) (string, error) { return c.publish(token, repo, name, text) },
		func(token, endpoint string) (string, string) { return c.fetch(token, endpoint, name) }
}

func TestCargoAccessRulesHoldAcrossKillsWithStockCargo(t *testing.T) {
	f := newReclaimProcesses(t, "cargo-access")
	publish, fetch := cargoAccessClient(t, f).of("access-words")
	accessJourney{format: "cargo", governs: func(path string) bool { return strings.HasSuffix(path, ".crate") }, publish: publish, fetch: fetch}.run(f, "cargo-access")
}

func cargoAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(root, ".cache/cratectl-rust-1.100.0/stock/bin/cargo")
	if _, err := os.Stat(tool); err != nil {
		if tool, err = exec.LookPath("cargo"); err != nil {
			t.Fatal("stock cargo is required; integration never silently skips", err)
		}
	}
	run := func(token, repo, dir string, args ...string) (string, string, error) {
		t.Helper()
		home := t.TempDir()
		index, _ := json.Marshal("sparse+" + f.url() + "/cargo/" + repo + "/index/")
		lifecycleFile(t, home, "config.toml", []byte("[registry]\nglobal-credential-providers = [\"cargo:token\"]\n[registries.cratectl]\nindex = "+string(index)+"\n"))
		env := []string{"HOME=" + home, "CARGO_HOME=" + home, "CARGO_REGISTRIES_CRATECTL_TOKEN=" + token, "CARGO_HTTP_CAINFO=" + f.ca, "CARGO_TERM_COLOR=never", "CARGO_NET_RETRY=0", "CARGO_TARGET_DIR=" + filepath.Join(dir, "target")}
		rustup := os.Getenv("RUSTUP_HOME")
		if user, err := os.UserHomeDir(); rustup == "" && err == nil {
			rustup = filepath.Join(user, ".rustup")
		}
		if _, err := os.Stat(rustup); err == nil {
			env = append(env, "RUSTUP_HOME="+rustup)
		}
		out, err := lifecycleClient(t, dir, token, env, tool, args...)
		return home, out, err
	}
	crate := func(name, source, rest string) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "src"), 0700); err != nil {
			t.Fatal(err)
		}
		lifecycleFile(t, dir, "Cargo.toml", []byte("[package]\nname = \""+name+"\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\ndescription = \"cratectl access fixture\"\n"+rest))
		lifecycleFile(t, filepath.Join(dir, "src"), "lib.rs", []byte("// "+source))
		return dir
	}
	return accessClient{
		publish: func(token, repo, name, text string) (string, error) {
			_, out, err := run(token, repo, crate(name, text, ""), "publish", "--registry", "cratectl", "--allow-dirty", "--no-verify")
			return out, err
		},
		fetch: func(token, endpoint, name string) (string, string) {
			home, out, err := run(token, endpoint, crate("access-app", "app", "[dependencies]\n"+name+" = { version = \"=1.0.0\", registry = \"cratectl\" }\n"), "fetch")
			if err != nil {
				return "", out
			}
			found, _ := filepath.Glob(filepath.Join(home, "registry", "cache", "*", name+"-1.0.0.crate"))
			if len(found) != 1 {
				t.Fatal("fetched crate", found, out)
			}
			compressed, err := gzip.NewReader(bytes.NewReader(mustRead(t, found[0])))
			if err != nil {
				t.Fatal(err)
			}
			for archive := tar.NewReader(compressed); ; {
				member, err := archive.Next()
				if err != nil {
					t.Fatal("the crate has no lib.rs", err)
				}
				if member.Name == name+"-1.0.0/src/lib.rs" {
					text, err := io.ReadAll(archive)
					if err != nil {
						t.Fatal(err)
					}
					return strings.TrimPrefix(string(text), "// "), out
				}
			}
		}}
}

func TestNuGetAccessRulesHoldAcrossKillsWithStockDotnet(t *testing.T) {
	const id = "Cratectl.Access.Words"
	f := newReclaimProcesses(t, "nuget-access")
	publish, fetch := nugetAccessClient(t, f).of(id)
	accessJourney{format: "nuget", loopback: true, governs: func(path string) bool { return path == store.NuGetPath(strings.ToLower(id), "1.0.0") }, publish: publish, fetch: fetch}.run(f, "nuget-access")
}

func nugetAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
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
	run := func(token, repo, dir string, args ...string) (string, error) {
		t.Helper()
		// dotnet on macOS trusts only the system store, so the feed is plain
		// loopback HTTP, as in the other NuGet journeys.
		config := lifecycleFile(t, dir, "NuGet.Config", []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+f.url()+"/nuget/"+repo+
			`/index.json" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" /><add key="ClearTextPassword" value="`+token+`" /></cratectl></packageSourceCredentials></configuration>`))
		return lifecycleClient(t, dir, token, []string{"HOME=" + f.private, "TMPDIR=" + dir, "DOTNET_CLI_HOME=" + filepath.Join(f.private, "dotnet-home"), "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1",
			"NUGET_PACKAGES=" + filepath.Join(dir, "packages"), "NUGET_HTTP_CACHE_PATH=" + filepath.Join(dir, "http-cache"), "NUGET_API_KEY=" + token, "MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0"},
			dotnet, append(args, "--configfile", config)...)
	}
	return accessClient{
		publish: func(token, repo, id, text string) (string, error) {
			dir := t.TempDir()
			return run(token, repo, dir, "nuget", "push", lifecycleFile(t, dir, id+".1.0.0.nupkg", nugetPackage(t, id, "1.0.0", "", text)), "--source", "cratectl", "--no-symbols")
		},
		fetch: func(token, endpoint, id string) (string, string) {
			dir := t.TempDir()
			project := lifecycleFile(t, dir, "Owned.csproj", []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>`+
				`<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><PackageReference Include="`+id+`" Version="[1.0.0]" /></ItemGroup></Project>`))
			out, err := run(token, endpoint, dir, "restore", project, "--packages", filepath.Join(dir, "restored"), "--no-http-cache", "--force", "--verbosity", "minimal")
			if err != nil {
				return "", out
			}
			key := strings.ToLower(id)
			text, err := zipMemberText(mustRead(t, filepath.Join(dir, "restored", key, "1.0.0", key+".1.0.0.nupkg")), "content/owned.txt")
			if err != nil {
				t.Fatal("restored package", err)
			}
			return text, out
		}}
}

func TestGoAccessRulesHoldAcrossKillsWithStockGo(t *testing.T) {
	f := newReclaimProcesses(t, "go-access")
	publish, fetch := goAccessClient(t, f).of("example.test/access/words")
	accessJourney{format: "go", governs: func(path string) bool { return strings.HasSuffix(path, ".zip") }, publish: publish, fetch: fetch}.run(f, "go-access")
}

// The go command has no publication, so stock curl uploads the module.
func goAccessClient(t *testing.T, f *reclaimProcesses) accessClient {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	goCLI := filepath.Join(root, ".cache/go/bin/go")
	if _, err := os.Stat(goCLI); err != nil {
		t.Fatal("the project's stock go command is required; integration never silently skips", err)
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	escape := func(path string) string {
		t.Helper()
		escaped, err := module.EscapePath(path)
		if err != nil {
			t.Fatal(err)
		}
		return escaped
	}
	return accessClient{
		publish: func(token, repo, path, text string) (string, error) {
			dir := t.TempDir()
			archive := lifecycleFile(t, dir, "module.zip", goModuleZip(t, path, "v1.0.0", "module "+path+"\n\ngo 1.21\n", "words.txt", text))
			header := lifecycleFile(t, dir, "header", []byte("Authorization: Bearer "+token+"\nX-Cratectl-Module-Time: 2026-12-15T10:00:00Z\n"))
			return lifecycleClient(t, dir, token, nil, curl, "--disable", "--silent", "--show-error", "--fail-with-body", "--cacert", f.ca, "--header", "@"+header, "--upload-file", archive, f.url()+"/go/"+repo+"/"+escape(path)+"/@v/v1.0.0.zip")
		},
		fetch: func(token, endpoint, path string) (string, string) {
			dir := t.TempDir()
			host := strings.TrimPrefix(f.url(), "https://")
			hostname, _, _ := strings.Cut(host, ":")
			netrc := lifecycleFile(t, dir, "netrc", []byte("machine "+host+" login token password "+token+"\nmachine "+hostname+" login token password "+token+"\n"))
			lifecycleFile(t, dir, "go.mod", []byte("module example.test/consumer\n\ngo 1.21\n"))
			// -modcacherw lets the test's directory be removed again.
			out, err := lifecycleClient(t, dir, token, []string{"HOME=" + dir, "GOENV=off", "GOWORK=off", "GOFLAGS=-modcacherw", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "CGO_ENABLED=0",
				"GOPROXY=" + f.url() + "/go/" + endpoint, "GONOPROXY=none", "GOPRIVATE=", "GOSUMDB=off", "GOVCS=*:off", "GOAUTH=netrc", "NETRC=" + netrc, "SSL_CERT_FILE=" + f.ca,
				"GOMODCACHE=" + filepath.Join(dir, "modcache"), "GOPATH=" + filepath.Join(dir, "gopath"), "GOCACHE=" + filepath.Join(dir, "buildcache")},
				goCLI, "mod", "download", path+"@v1.0.0")
			if err != nil {
				return "", out
			}
			return string(mustRead(t, filepath.Join(dir, "modcache", escape(path)+"@v1.0.0", "words.txt"))), out
		}}
}
