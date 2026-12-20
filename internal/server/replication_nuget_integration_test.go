//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// nugetPackage builds an inert nupkg with a root nuspec and one content file.
func nugetPackage(t *testing.T, id, version, dependency, payload string) []byte {
	t.Helper()
	dependencies := ""
	if dependency != "" {
		dependencies = `<dependencies><group targetFramework="net10.0"><dependency id="` + dependency + `" version="[1.0.0]" /></group></dependencies>`
	}
	nuspec := `<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>` + id +
		`</id><version>` + version + `</version><authors>cratectl owned fixture</authors><description>Inert replication fixture</description>` + dependencies + `</metadata></package>`
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	for _, file := range [][2]string{{id + ".nuspec", nuspec}, {"lib/net10.0/_._", ""}, {"content/owned.txt", payload}} {
		w, err := archive.Create(file[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Stock dotnet pushes a package and its dependency to a source tenant; a
// replica in another tenant pulls them, inspecting each package and
// rebuilding its catalog, and stock dotnet restores the graph from the
// replica with exact bytes. An unlisting at the source reaches the replica on
// the next pass, the replica refuses pushes and unlisting, a package whose
// nuspec names another identity is refused, and a source denial of the
// dependency makes a fresh restore fail.
func TestReplicationPullsNuGetPackagesWithStockDotnet(t *testing.T) {
	replicationNuGetJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsNuGetPackagesWithStockDotnet(t *testing.T) {
	replicationNuGetJourney(t, true)
}

// The same journey over HTTPS: the replica pulls the source's feed over TLS,
// trusting the source's CA as a private upstream authority, and stock dotnet
// pushes and restores over HTTPS, trusting the same CA through OpenSSL's
// SSL_CERT_FILE, which only Linux builds read. Elsewhere stock dotnet runs
// in a Linux container (CRATECTL_LINUX_DOTNET names a Linux SDK for the
// Docker host) that reaches the installation as example.com, which the test
// certificate names.
func TestReplicationOverHTTPSNuGetPackagesWithStockDotnet(t *testing.T) {
	replicationNuGetJourneyWith(t, false, true)
}

func replicationNuGetJourney(t *testing.T, installations bool) {
	replicationNuGetJourneyWith(t, installations, false)
}

func replicationNuGetJourneyWith(t *testing.T, installations, secure bool) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var docker, sdk, dotnet string
	if secure && runtime.GOOS != "linux" {
		if docker, err = exec.LookPath("docker"); err != nil {
			t.Fatal("docker is required to run stock dotnet on Linux; integration never silently skips", err)
		}
		sdk = os.Getenv("CRATECTL_LINUX_DOTNET")
		if _, err := os.Stat(filepath.Join(sdk, "dotnet")); sdk == "" || err != nil {
			t.Fatal("CRATECTL_LINUX_DOTNET must name a Linux .NET SDK for the Docker host; integration never silently skips", err)
		}
		linuxClientReady(t, docker)
	} else {
		// The project's pinned SDK locally; the runner's stock SDK on CI.
		dotnet = filepath.Join(root, ".cache/cratectl-dotnet-sdk-10.0.403/install/dotnet")
		if _, err := os.Stat(dotnet); err != nil {
			if dotnet, err = exec.LookPath("dotnet"); err != nil {
				t.Fatal("stock dotnet is required; integration never silently skips", err)
			}
		}
	}
	p, done := newReplicationPairOn(t, "nuget-replica", secure, installations)
	defer done()
	const repo = "dotnetpkgs"
	const app, dependency = "Cratectl.Replica.Application", "Cratectl.Replica.Dependency"
	p.repositories(repo, "nuget")
	private := t.TempDir()
	env := []string{"HOME=" + private, "TMPDIR=" + private, "DOTNET_CLI_HOME=" + filepath.Join(private, "home"),
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1", "DOTNET_NOLOGO=1", "NUGET_PACKAGES=" + filepath.Join(private, "packages"),
		"NUGET_HTTP_CACHE_PATH=" + filepath.Join(private, "http-cache"), "NUGET_AUDIT_MODE=direct", "NO_PROXY=*", "no_proxy=*",
		// Each journey starts its own MSBuild processes rather than reusing
		// nodes whose home and temporary directories an earlier test removed.
		"MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0"}
	if secure {
		ca := filepath.Join(private, "ca.pem")
		if err := os.WriteFile(ca, mustRead(t, p.caFile), 0o600); err != nil {
			t.Fatal(err)
		}
		env = append(env, "SSL_CERT_FILE="+ca)
	}
	runs := 0
	run := func(dir string, extra []string, args ...string) (string, error) {
		var out bytes.Buffer
		var cmd *exec.Cmd
		if docker != "" {
			// The private directory is mounted at its own path, and keys
			// reach the container through a private file.
			runs++
			file := filepath.Join(private, "container-"+strconv.Itoa(runs)+".env")
			vars := append(append([]string{"PATH=/usr/share/dotnet:/usr/bin:/bin", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1"}, env...), extra...)
			if err := os.WriteFile(file, []byte(strings.Join(vars, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd = exec.Command(docker, append([]string{"run", "--rm", "--pull", "never", "--name", "cratectl-nuget-replica-" + strconv.Itoa(os.Getpid()) + "-" + strconv.Itoa(runs),
				"--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()), "--add-host", "example.com:host-gateway", "--env-file", file,
				"-v", sdk + ":/usr/share/dotnet:ro", "-v", private + ":" + private, "-w", dir, linuxClientImage, "dotnet"}, args...)...)
		} else {
			cmd = exec.Command(dotnet, args...)
			cmd.Dir, cmd.Env = dir, append(append([]string{"PATH=" + filepath.Dir(dotnet) + ":/usr/bin:/bin"}, env...), extra...)
		}
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	source, replicaSource := p.base+"/nuget/"+repo+"/index.json", p.rbase+"/nuget/"+repo+"/index.json"
	if docker != "" {
		// One installation answers both tenants as example.com.
		_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
		base := "https://example.com:" + port
		p.s.PublicURL = base
		source, replicaSource = base+"/nuget/"+repo+"/index.json", base+"/nuget/"+repo+"/index.json"
	}
	// Each credential gets its own NuGet.Config, in its own directory for
	// commands that only read the working directory's configuration: one URL
	// serves both tenants on one installation, and the replica's credentials
	// address the replica's installation.
	configs := map[string]string{}
	configFor := func(token string) string {
		if path, ok := configs[token]; ok {
			return path
		}
		dir := filepath.Join(private, "config-"+strconv.Itoa(len(configs)))
		path := filepath.Join(dir, "NuGet.Config")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		url := source
		if token == p.replicaReader || token == p.replicaAdmin {
			url = replicaSource
		}
		if err := os.WriteFile(path, []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+url+
			`" allowInsecureConnections="true" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" /><add key="ClearTextPassword" value="`+
			token+`" /></cratectl></packageSourceCredentials></configuration>`), 0600); err != nil {
			t.Fatal(err)
		}
		configs[token] = path
		return path
	}
	packages := map[string][]byte{
		dependency: nugetPackage(t, dependency, "1.0.0", "", "Owned replicated dependency.\n"),
		app:        nugetPackage(t, app, "1.0.0", dependency, "Owned replicated application.\n"),
	}
	push := func(token, id string) (string, error) {
		file := filepath.Join(private, id+".1.0.0.nupkg")
		if err := os.WriteFile(file, packages[id], 0600); err != nil {
			t.Fatal(err)
		}
		return run(private, []string{"NUGET_API_KEY=" + token}, "nuget", "push", file, "--source", "cratectl", "--configfile", configFor(token), "--no-symbols")
	}
	for _, id := range []string{dependency, app} {
		if out, err := push(p.sourceOwner, id); err != nil {
			t.Fatal("dotnet nuget push to the source", id, err, out)
		}
	}
	if secure {
		// Without the source's CA the replica refuses the connection rather
		// than skip verification.
		if err := upstream.SetTrustRoots(nil); err != nil {
			t.Fatal(err)
		}
		w := mavenHTTP(t, p.rs, p.replicaAdmin, "POST", "/api/v1/repositories/"+repo+"/replication/run", "")
		var untrusted struct {
			Complete bool   `json:"complete"`
			Failure  string `json:"failure"`
		}
		if json.Unmarshal(w.Body.Bytes(), &untrusted) != nil || untrusted.Complete || untrusted.Failure == "" {
			t.Fatal("a pass completed against an untrusted source", w.Code, w.Body.String())
		}
		t.Log("untrusted source refused:", untrusted.Failure)
		if err := upstream.SetTrustRoots(mustRead(t, p.caFile)); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}

	// Stock dotnet restores the graph from the replica.
	config := configFor(p.replicaReader)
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
	if out, err := restore(); err != nil {
		// Repeat with detailed output so a failure on a runner says why.
		detail, _ := run(private, nil, "restore", filepath.Join(private, "consumer-1", "Owned.csproj"), "--configfile", config,
			"--packages", filepath.Join(private, "consumer-1", "packages"), "--no-http-cache", "--force", "--verbosity", "detailed")
		if len(detail) > 6000 {
			detail = detail[len(detail)-6000:]
		}
		t.Fatal("dotnet restore from the replica", err, out, detail)
	}

	// An unlisting at the source reaches the replica on its next pass.
	listed := func() bool {
		t.Helper()
		w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/api/v1/repositories/"+repo+"/artifacts/reference?path="+url.QueryEscape(store.NuGetPath(strings.ToLower(app), "1.0.0")), "")
		var item struct {
			Metadata struct {
				Listed *bool `json:"listed"`
			} `json:"metadata"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &item) != nil {
			t.Fatal("replica reference", w.Code, w.Body.String())
		}
		return item.Metadata.Listed == nil || *item.Metadata.Listed
	}
	unlist := func(token string) (string, error) {
		// The pinned SDK's delete has no environment key or --configfile; it
		// reads the working directory's NuGet.Config, and HTTP parsing drops
		// the key's leading whitespace.
		return run(filepath.Dir(configFor(token)), nil, "nuget", "delete", app, "1.0.0", "--source", "cratectl", "--api-key= "+token, "--non-interactive")
	}
	if out, err := unlist(p.sourceOwner); err != nil {
		t.Fatal("dotnet nuget delete at the source", err, out)
	}
	if !listed() {
		t.Fatal("replica unlisted before a pass")
	}
	if got := p.replicate(repo); got["updated"] != 1 {
		t.Fatal("listing pass", got)
	}
	if listed() {
		t.Fatal("replica still lists a package the source unlisted")
	}
	if out, err := restore(); err != nil {
		t.Fatal("exact restore of an unlisted package", err, out)
	}

	// The replica refuses pushes and listing changes.
	if out, err := push(p.replicaAdmin, dependency); err == nil {
		t.Fatal("push to a replica accepted", out)
	}
	if out, err := unlist(p.replicaAdmin); err == nil {
		t.Fatal("unlisting on a replica accepted", out)
	}

	// The replica inspects packages itself.
	ctx := context.Background()
	other := nugetPackage(t, "Cratectl.Replica.Other", "1.0.0", "", "Mismatched.\n")
	object, err := p.rs.Blobs.Put(ctx, p.replica.Tenant, bytes.NewReader(other), "", int64(len(other)))
	if err != nil {
		t.Fatal(err)
	}
	entry := store.ReplicationEntry{Path: store.NuGetPath(strings.ToLower(dependency), "1.0.0"), Digest: object.Digest, Size: object.Size, MediaType: "application/octet-stream", Metadata: []byte(`{}`)}
	if failure := p.rs.replicationDerive(ctx, p.replica, store.Repository{Name: repo, Format: "nuget"}, &entry, object); failure != "upstream_metadata_invalid" {
		t.Fatal("a package naming another identity was accepted", failure)
	}

	// A source denial of the dependency withdraws it from the replica.
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, strings.ToLower(dependency)) {
			p.deny(repo, path, digest)
		}
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := restore(); err == nil {
		t.Fatal("restored a dependency withdrawn at the source", out)
	}
}

// The NuGet template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, a writer pushes a
// package with the template's dotnet nuget push line, through the
// template's NuGet.Config for the service index and with the writer token
// as the API key, and a reader restores a project through the same
// NuGet.Config, whose password comes from the variable the template names,
// with its dotnet restore line. dotnet trusts the
// operator's CA through OpenSSL's standard SSL_CERT_FILE, which only Linux
// builds read, so elsewhere stock dotnet runs in a Linux container
// (CRATECTL_LINUX_DOTNET names a Linux SDK for the Docker host) that
// reaches the installation as example.com, which the test certificate
// names. Without that CA the same restore is refused before any request
// reaches the server.
func TestClientConfigurationNuGetTemplateWorksWithStockDotnet(t *testing.T) {
	var docker, dotnet, sdk string
	var err error
	if runtime.GOOS == "linux" {
		if dotnet, err = exec.LookPath("dotnet"); err != nil {
			t.Fatal("stock dotnet is required; integration never silently skips", err)
		}
	} else {
		if docker, err = exec.LookPath("docker"); err != nil {
			t.Fatal("docker is required to run stock dotnet on Linux; integration never silently skips", err)
		}
		sdk = os.Getenv("CRATECTL_LINUX_DOTNET")
		if _, err := os.Stat(filepath.Join(sdk, "dotnet")); sdk == "" || err != nil {
			t.Fatal("CRATECTL_LINUX_DOTNET must name a Linux .NET SDK for the Docker host; integration never silently skips", err)
		}
	}
	p, done := newReplicationPairWith(t, "nuget-template-other", true)
	defer done()
	public := p.base
	if docker != "" {
		_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
		public = "https://example.com:" + port
	}
	p.s.PublicURL = public
	const repo = "nuget-tmpl"
	const id = "Cratectl.Template.Package"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "nuget", Mode: "hosted", Access: "tenant"})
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
	_, config, ok := strings.Cut(template, "-->\n")
	config, commands, ok2 := strings.Cut(config, "\n\n")
	var restore, push string
	for _, line := range strings.Split(commands, "\n") {
		switch {
		case strings.HasPrefix(line, "dotnet restore "):
			restore = line
		case strings.HasPrefix(line, "dotnet nuget push "):
			push = line
		}
	}
	if !ok || !ok2 || !strings.HasPrefix(config, "<configuration>") || restore == "" || push == "" {
		t.Fatal("the NuGet template changed shape", template)
	}
	private := t.TempDir()
	work := filepath.Join(private, "work")
	// The configuration lives apart from the working directories, so only
	// a command that names it reads it.
	for name, body := range map[string][]byte{
		"private/NuGet.Config":           []byte(config + "\n"),
		"publish/" + id + ".1.0.0.nupkg": nugetPackage(t, id, "1.0.0", "", "Owned template package.\n"),
		"ca.crt":                         mustRead(t, p.caFile),
		"consumer/Owned.csproj": []byte(`<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><NuGetAudit>false</NuGetAudit>` +
			`<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup><PackageReference Include="` + id + `" Version="[1.0.0]" /></ItemGroup></Project>`),
	} {
		path := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil || os.WriteFile(path, body, 0o644) != nil {
			t.Fatal("write", name, err)
		}
	}
	// paths are as dotnet sees them: the host's on Linux, the container's
	// mount elsewhere.
	at := work
	if docker != "" {
		at = "/work"
	}
	run := func(label, dir, script string, trusted bool, extra ...string) (string, error) {
		t.Helper()
		env := []string{"HOME=" + at + "/home-" + label, "DOTNET_CLI_HOME=" + at + "/home-" + label, "DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1",
			"DOTNET_NOLOGO=1", "NUGET_PACKAGES=" + at + "/packages-" + label, "NUGET_HTTP_CACHE_PATH=" + at + "/http-cache-" + label,
			"MSBUILDDISABLENODEREUSE=1", "DOTNET_CLI_USE_MSBUILD_SERVER=0", "NO_PROXY=*", "no_proxy=*"}
		if trusted {
			env = append(env, "SSL_CERT_FILE="+at+"/ca.crt")
		}
		env = append(env, extra...)
		var out bytes.Buffer
		var cmd *exec.Cmd
		if docker != "" {
			args := []string{"run", "--rm", "--pull", "never", "--name", "cratectl-nuget-template-" + label, "--user", strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()),
				"--add-host", "example.com:host-gateway", "-v", sdk + ":/usr/share/dotnet:ro", "-v", work + ":/work", "-w", "/work/" + dir,
				"-e", "PATH=/usr/share/dotnet:/usr/bin:/bin", "-e", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1"}
			for _, e := range env {
				args = append(args, "-e", e)
			}
			cmd = exec.Command(docker, append(args, linuxClientImage, "sh", "-eu", "-c", script)...)
		} else {
			cmd = exec.Command("/bin/sh", "-eu", "-c", script)
			cmd.Dir = filepath.Join(work, dir)
			cmd.Env = append([]string{"PATH=" + filepath.Dir(dotnet) + ":/usr/bin:/bin", "TMPDIR=" + private}, env...)
		}
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	if docker != "" {
		linuxClientReady(t, docker)
	}
	configured := strings.NewReplacer("/private/path/NuGet.Config", at+"/private/NuGet.Config", "PACKAGE.nupkg", id+".1.0.0.nupkg")
	if out, err := run("writer", "publish", configured.Replace(push), true, "CRATECTL_WRITER_TOKEN="+p.sourceOwner, "CRATECTL_READER_TOKEN="+p.sourceOwner); err != nil {
		t.Fatal("dotnet nuget push through the template", err, out)
	}
	script := configured.Replace(restore)
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/nuget/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	out, err := run("untrusted", "consumer", script, false, "CRATECTL_READER_TOKEN="+reader)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("dotnet sent a request to a server it could not verify", err, reached.Load(), out)
	}
	if out, err := run("reader", "consumer", script, true, "CRATECTL_READER_TOKEN="+reader); err != nil {
		t.Fatal("dotnet restore through the template", err, out)
	}
	key := strings.ToLower(id)
	if got, err := os.ReadFile(filepath.Join(work, "packages-reader", key, "1.0.0", key+".1.0.0.nupkg")); err != nil || !bytes.Equal(got, mustRead(t, filepath.Join(work, "publish", id+".1.0.0.nupkg"))) {
		t.Fatal("the restored package", err)
	}
}
