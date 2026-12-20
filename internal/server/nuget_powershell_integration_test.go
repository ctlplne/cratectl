//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// Stock PowerShell 7.7.1 with its bundled PSResourceGet publishes and
// installs PowerShell modules through a hosted NuGet repository. It
// publishes Words 1.0.0 and 1.1.0 and Greeter 1.0.0 and 1.1.0, whose
// manifest requires Words; finds them; installs Greeter with Words and runs
// it; and installs an exact older version. A reader cannot publish (403), a
// wrong credential installs nothing, another tenant's repository of the same
// name serves only its own Words, and a denied version leaves installs on
// the older one. PSResourceGet resolves through a feed's registrations: it
// finds and installs the same modules through a proxy of the repository,
// which serves its remote's registrations for the versions it lists, and
// through a group over the repository and one over the proxy, which serve
// the owning member's (ADR 0215).
//
// .NET on macOS keeps PSResourceGet's repository store in the account's own
// Library whatever HOME says, so off Linux the journey runs Linux PowerShell
// (CRATECTL_LINUX_PWSH names its root for the Docker host's architecture)
// in a container that reaches the installation as example.com, which the
// test certificate names. NuGet pushes only over HTTPS, so the journey
// trusts the test CA as an ordinary client would.
func TestNuGetRepositoriesWithStockPowerShell(t *testing.T) {
	root, _ := filepath.Abs("../..")
	pwsh := filepath.Join(root, ".cache/cratectl-powershell-7.7.1/pwsh")
	var docker, linux string
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(pwsh); err != nil {
			t.Fatal("pinned stock PowerShell 7.7.1 is required; integration never silently skips", err)
		}
	} else {
		var err error
		if docker, err = exec.LookPath("docker"); err != nil {
			t.Fatal("docker is required to run stock PowerShell on Linux; integration never silently skips", err)
		}
		linux = os.Getenv("CRATECTL_LINUX_PWSH")
		if _, err := os.Stat(filepath.Join(linux, "pwsh")); linux == "" || err != nil {
			t.Fatal("CRATECTL_LINUX_PWSH must name a Linux PowerShell 7.7.1 root for the Docker host; integration never silently skips", err)
		}
		linuxClientReady(t, docker)
	}
	p, done := newReplicationPairWith(t, "nuget-powershell-other", true)
	defer done()
	base := p.base
	if docker != "" {
		_, port, _ := strings.Cut(strings.TrimPrefix(p.base, "https://"), ":")
		base = "https://example.com:" + port
		p.s.PublicURL = base
	}
	const repo = "ps-hosted"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "nuget", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: repo, Format: "nuget", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "ps-reader")
	private := t.TempDir()
	ca, err := os.ReadFile(p.caFile)
	if err != nil || os.WriteFile(filepath.Join(private, "ca.pem"), ca, 0o600) != nil {
		t.Fatal("test CA", err)
	}
	runs := 0
	// powershell runs one script in a fresh home with the feed registered;
	// the token reaches it through the environment, never its arguments.
	powershell := func(endpoint, token, script string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		prelude := "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n" +
			"$secret = ConvertTo-SecureString $env:CRATECTL_TOKEN -AsPlainText -Force\n" +
			"$credential = [pscredential]::new('token', $secret)\n" +
			"Register-PSResourceRepository -Name cratectl -Uri '" + base + "/nuget/" + endpoint + "/index.json' -Trusted\n"
		env := []string{"HOME=" + home, "NO_PROXY=*", "no_proxy=*", "CRATECTL_TOKEN=" + token, "SSL_CERT_FILE=" + filepath.Join(private, "ca.pem"), "POWERSHELL_TELEMETRY_OPTOUT=1",
			"POWERSHELL_UPDATECHECK=Off", "DOTNET_CLI_TELEMETRY_OPTOUT=1", "TERM=dumb"}
		var cmd *exec.Cmd
		if docker == "" {
			cmd = exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", prelude+script)
			cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, env...)
		} else {
			// The token reaches the container through a private file, not
			// the docker command line.
			file := filepath.Join(home, "container.env")
			if err := os.WriteFile(file, []byte(strings.Join(append(env, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1"), "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd = exec.Command(docker, "run", "--rm", "--pull", "never", "--name", "cratectl-pwsh-"+strconv.Itoa(os.Getpid())+"-"+strconv.Itoa(runs),
				"--add-host", "example.com:host-gateway", "--env-file", file, "-v", linux+":/opt/pwsh:ro", "-v", private+":"+private, "-w", private,
				linuxClientImage, "/opt/pwsh/pwsh", "-NoProfile", "-NonInteractive", "-Command", prelude+script)
		}
		var out bytes.Buffer
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	must := func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err, out)
		}
		return out
	}
	// module writes a module's manifest and script.
	module := func(owner, name, version, body string, requires ...string) string {
		dir := filepath.Join(private, "src", owner, version, name)
		required := ""
		if len(requires) > 0 {
			required = "RequiredModules = @(@{ModuleName = '" + requires[0] + "'; ModuleVersion = '1.0.0'})\n"
		}
		manifest := "@{\nRootModule = '" + name + ".psm1'\nModuleVersion = '" + version + "'\nGUID = '" + map[string]string{"Words": "6f9b8a11-2e4c-4f7e-9a51-0c3d2b7e1a01", "Greeter": "8d2c4e55-7a1b-4c3d-8e9f-1a2b3c4d5e02"}[name] + "'\n" +
			"Author = 'cratectl'\nDescription = 'cratectl PowerShell client fixture'\nFunctionsToExport = @('Get-" + name + "')\n" + required + "}\n"
		if err := os.MkdirAll(dir, 0o700); err != nil || os.WriteFile(filepath.Join(dir, name+".psd1"), []byte(manifest), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, name+".psm1"), []byte(body), 0o600) != nil {
			t.Fatal("module", name, err)
		}
		return dir
	}
	words := func(owner, version, greeting string) string {
		return module(owner, "Words", version, "function Get-Words { '"+greeting+"' }\n")
	}
	greeter := func(version string) string {
		return module("source", "Greeter", version, "function Get-Greeter { (Get-Words) + ' from greeter "+version+"' }\n", "Words")
	}
	// publish publishes a module; PowerShell checks a manifest's required
	// modules against those installed, so they are installed from the feed
	// first, as a developer's machine would have them.
	publish := func(dir, token string, requires ...string) (string, error) {
		install := ""
		for _, name := range requires {
			install += "Install-PSResource -Name " + name + " -Repository cratectl -Credential $credential -TrustRepository -Scope CurrentUser\n"
		}
		return powershell(repo, token, install+"Publish-PSResource -Path '"+dir+"' -Repository cratectl -ApiKey $env:CRATECTL_TOKEN -Credential $credential\n")
	}
	t.Log("stock PowerShell", strings.TrimSpace(must(powershell(repo, reader, "\"$($PSVersionTable.PSVersion) PSResourceGet $((Get-Module -ListAvailable Microsoft.PowerShell.PSResourceGet).Version)\"\n"))))

	if out, err := publish(words("source", "1.0.0", "Hello 1.0"), reader); err == nil || !strings.Contains(out, "403 (Forbidden)") {
		t.Fatal("a reader's publication with PowerShell was not refused for its authority", err, out)
	}
	must(publish(words("source", "1.0.0", "Hello 1.0"), p.sourceOwner))
	must(publish(greeter("1.0.0"), p.sourceOwner, "Words"))
	must(publish(words("source", "1.1.0", "Hello 1.1"), p.sourceOwner))
	must(publish(greeter("1.1.0"), p.sourceOwner, "Words"))
	// install installs Greeter, at a version when given, and prints what it
	// says.
	install := func(endpoint, token, version string) (string, error) {
		pinned := ""
		if version != "" {
			pinned = " -Version '" + version + "'"
		}
		return powershell(endpoint, token, "Install-PSResource -Name Greeter"+pinned+" -Repository cratectl -Credential $credential -TrustRepository -Scope CurrentUser\n"+
			"Import-Module Greeter\nGet-Greeter\n")
	}
	found := must(powershell(repo, reader, "Find-PSResource -Name Greeter -Version '*' -Repository cratectl -Credential $credential | ForEach-Object { $_.Version.ToString() }\n"))
	if !strings.Contains(found, "1.0.0") || !strings.Contains(found, "1.1.0") {
		t.Fatal("Find-PSResource", found)
	}
	if got := strings.TrimSpace(must(install(repo, reader, ""))); !strings.HasSuffix(got, "Hello 1.1 from greeter 1.1.0") {
		t.Fatal("Install-PSResource", got)
	}
	if got := strings.TrimSpace(must(install(repo, reader, "1.0.0"))); !strings.HasSuffix(got, "from greeter 1.0.0") {
		t.Fatal("Install-PSResource of an exact version", got)
	}
	// PSResourceGet searches only nuget.org, Artifactory, GitHub Packages
	// and MyGet; with any other V3 feed it resolves exact names through
	// registrations, so registrations are all it needs from a feed.
	if out, err := powershell(repo, reader, "Find-PSResource -Name 'Gree*' -Repository cratectl -Credential $credential\n"); err == nil ||
		!strings.Contains(out, "not supported for the V3 server protocol repository") {
		t.Fatal("PSResourceGet searched a generic V3 feed", err, out)
	}

	// Through a proxy of the repository and groups over it and over the
	// proxy.
	const proxy, hostedGroup, proxyGroup = "ps-proxy", "ps-group", "ps-proxy-group"
	origin := p.base + "/nuget/" + repo + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/ps-origin"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: origin}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: proxy, Format: "nuget", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream:          &upstream.Config{URL: origin + "flat/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "ps-origin"},
			NuGetRegistration: &upstream.Config{URL: origin + "registration/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "ps-origin"},
			Cache:             store.CacheSettings{FreshSeconds: 60, StaleSeconds: 600, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: hostedGroup, Format: "nuget", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo}}},
		store.Repository{Name: proxyGroup, Format: "nuget", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{proxy}}})
	for _, endpoint := range []string{proxy, hostedGroup, proxyGroup} {
		found := must(powershell(endpoint, reader, "Find-PSResource -Name Greeter -Version '*' -Repository cratectl -Credential $credential | ForEach-Object { $_.Version.ToString() }\n"))
		if !strings.Contains(found, "1.0.0") || !strings.Contains(found, "1.1.0") {
			t.Fatal("Find-PSResource through", endpoint, found)
		}
		if got := strings.TrimSpace(must(install(endpoint, reader, ""))); !strings.HasSuffix(got, "Hello 1.1 from greeter 1.1.0") {
			t.Fatal("Install-PSResource through", endpoint, got)
		}
		if got := strings.TrimSpace(must(install(endpoint, reader, "1.0.0"))); !strings.HasSuffix(got, "from greeter 1.0.0") {
			t.Fatal("Install-PSResource of an exact version through", endpoint, got)
		}
	}

	// Authorization and tenancy.
	if out, err := install(repo, "not-a-valid-token-for-this-feed-0000", ""); err == nil {
		t.Fatal("PowerShell installed with a wrong credential", out)
	}
	must(publish(words("other", "1.0.0", "Hello from the other tenant"), p.replicaAdmin))
	if out, err := install(repo, p.replicaReader, ""); err == nil {
		t.Fatal("another tenant installed this tenant's module", out)
	}
	if got := strings.TrimSpace(must(powershell(repo, p.replicaReader, "Install-PSResource -Name Words -Repository cratectl -Credential $credential -TrustRepository -Scope CurrentUser\nImport-Module Words\nGet-Words\n"))); !strings.HasSuffix(got, "Hello from the other tenant") {
		t.Fatal("same coordinates in two tenants", got)
	}
	// Policy: denying Words 1.1.0 leaves installs on 1.0.0.
	stored := p.artifacts(repo)
	path := ""
	for candidate := range stored {
		if strings.Contains(strings.ToLower(candidate), "words") && strings.Contains(candidate, "1.1.0") && strings.HasSuffix(candidate, ".nupkg") {
			path = candidate
		}
	}
	if path == "" {
		t.Fatal("Words 1.1.0 was not stored", stored)
	}
	p.deny(repo, path, stored[path])
	if got := strings.TrimSpace(must(install(repo, reader, ""))); !strings.HasSuffix(got, "Hello 1.0 from greeter 1.1.0") {
		t.Fatal("a denied version was installed", got)
	}
}
