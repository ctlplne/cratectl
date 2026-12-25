//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// nuget.exe and Chocolatey are .NET Framework programs, which run on Linux with
// Mono. Chocolatey publishes its Linux build as an image for amd64 only. The
// programs in it are the same for every architecture, so they are taken out and
// run by the Mono of this one.
const (
	monoImage       = "docker.io/library/mono@sha256:34d816779b1248b5cfd095770b64ecbaf1798e2aca693a91c11a018dce9c7ad5"
	chocolateyImage = "docker.io/chocolatey/choco@sha256:387969cdf71f529f943880b72318e8275ad1b7f48d419315255ceb3f7c7109cd"
)

// monoClient is a container with stock nuget.exe 7.9.1 and stock Chocolatey
// 2.8.0, which reaches the installation as example.com and trusts its CA.
type monoClient struct {
	t                         *testing.T
	docker, name, base, local string
	homes                     int
}

func startMonoClient(t *testing.T, base, caFile string) *monoClient {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	nuget := filepath.Join(root, ".cache/cratectl-nuget-exe-7.9.1/NuGet.exe")
	if _, err := os.Stat(nuget); err != nil {
		t.Fatal("pinned stock nuget.exe 7.9.1 is required; integration never silently skips", err)
	}
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	c := &monoClient{t: t, docker: stockTool(t, "docker"), name: "cratectl-mono-" + strings.ToLower(strings.Trim(token[:12], "-_")), base: base, local: t.TempDir()}
	for image, platform := range map[string]string{monoImage: "linux/" + runtime.GOARCH, chocolateyImage: "linux/amd64"} {
		if out, err := c.command("images", "-q", image); err != nil || strings.TrimSpace(out) == "" {
			c.must("pull", "--quiet", "--platform", platform, image)
		}
	}
	unpacked := filepath.Join(c.local, "chocolatey")
	c.must("create", "--platform", "linux/amd64", "--name", c.name+"-choco", chocolateyImage)
	t.Cleanup(func() { exec.Command(c.docker, "rm", c.name+"-choco").Run() })
	c.must("cp", c.name+"-choco:/opt/chocolatey", unpacked)
	c.must("run", "--detach", "--rm", "--name", c.name, "--add-host", "example.com:host-gateway", monoImage, "sleep", "3600")
	t.Cleanup(func() { exec.Command(c.docker, "stop", "--time", "1", c.name).Run() })
	c.must("exec", c.name, "mkdir", "-p", "/opt/nuget", "/w")
	c.must("cp", nuget, c.name+":/opt/nuget/NuGet.exe")
	c.must("cp", unpacked, c.name+":/opt/chocolatey")
	c.must("cp", caFile, c.name+":/usr/local/share/ca-certificates/cratectl.crt")
	c.must("exec", c.name, "sh", "-c", "chmod 644 /usr/local/share/ca-certificates/cratectl.crt && update-ca-certificates >/dev/null 2>&1 && cert-sync --quiet /etc/ssl/certs/ca-certificates.crt")
	t.Log(c.must("exec", c.name, "sh", "-c", "mono /opt/nuget/NuGet.exe help | sed -n 1p; printf 'Chocolatey '; ChocolateyInstall=/opt/chocolatey mono /opt/chocolatey/choco.exe --version | tail -1; mono --version | sed -n 1p"))
	return c
}

func (c *monoClient) command(args ...string) (string, error) {
	out, err := exec.CommandContext(c.t.Context(), c.docker, args...).CombinedOutput()
	return string(out), err
}

func (c *monoClient) must(args ...string) string {
	c.t.Helper()
	out, err := c.command(args...)
	if err != nil {
		c.t.Fatal("docker", args[:min(len(args), 3)], err, out)
	}
	return out
}

// monoHome is one person's machine: a home of its own that is set up for one feed
// and one credential.
type monoHome struct {
	c          *monoClient
	dir, token string
}

// home sets up the credential in files, never on a command line of this host.
func (c *monoClient) home(token, endpoint string) monoHome {
	c.t.Helper()
	c.homes++
	h := monoHome{c, "/w/" + strconv.Itoa(c.homes), token}
	local := filepath.Join(c.local, strconv.Itoa(c.homes))
	if err := os.Mkdir(local, 0700); err != nil {
		c.t.Fatal(err)
	}
	feed := c.base + "/nuget/" + endpoint + "/index.json"
	lifecycleFile(c.t, local, "token", []byte(token))
	lifecycleFile(c.t, local, "NuGet.Config", []byte(`<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /><add key="cratectl" value="`+feed+
		`" /></packageSources><packageSourceCredentials><cratectl><add key="Username" value="token" /><add key="ClearTextPassword" value="`+token+`" /></cratectl></packageSourceCredentials></configuration>`))
	lifecycleFile(c.t, local, "env.sh", []byte("cd "+h.dir+"\nexport HOME="+h.dir+" ChocolateyInstall="+h.dir+"/choco FEED="+feed+" TOKEN=\"$(cat token)\"\n"+
		"nuget() { mono /opt/nuget/NuGet.exe \"$@\" -NonInteractive; }\nchoco() { mono \"$ChocolateyInstall/choco.exe\" \"$@\" --no-color; }\n"))
	c.must("cp", local, c.name+":"+h.dir)
	return h
}

// chocolatey is a home in which Chocolatey is installed and knows the feed.
func (c *monoClient) chocolatey(token, endpoint string) monoHome {
	c.t.Helper()
	h := c.home(token, endpoint)
	if out, err := h.run(`cp -r /opt/chocolatey "$ChocolateyInstall" && choco source remove --name=chocolatey && choco source add --name=cratectl --source="$FEED" --user=token --password="$TOKEN"`); err != nil {
		c.t.Fatal("set Chocolatey up", err, out)
	}
	return h
}

func (h monoHome) run(script string) (string, error) {
	h.c.t.Helper()
	out, err := h.c.command("exec", h.c.name, "sh", "-c", ". "+h.dir+"/env.sh\n"+script)
	return strings.ReplaceAll(out, h.token, "[redacted]"), err
}

// packageFiles writes a package's description and text file in the home.
func (h monoHome) packageFiles(id, version, text, dependency, folder string) {
	h.c.t.Helper()
	if dependency != "" {
		dependency = `<dependencies><dependency id="` + dependency + `" version="1.0.0" /></dependencies>`
	}
	dir := h.c.t.TempDir()
	spec := lifecycleFile(h.c.t, dir, "spec", []byte(`<?xml version="1.0" encoding="utf-8"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>`+id+`</id><version>`+version+
		`</version><title>`+id+`</title><authors>cratectl</authors><description>Fixture of the cratectl journeys: `+id+`.</description><tags>cratectl</tags>`+dependency+
		`</metadata><files><file src="words.txt" target="`+folder+`" /></files></package>`))
	h.c.must("cp", spec, h.c.name+":"+h.dir+"/"+id+".nuspec")
	h.c.must("cp", lifecycleFile(h.c.t, dir, "text", []byte(text)), h.c.name+":"+h.dir+"/words.txt")
}

// Stock nuget.exe and stock Chocolatey pack, publish, search, install and
// update packages with a dependency, over HTTPS, in a hosted repository, a proxy
// of it and a group that takes each package from the member that owns it.
// Outside Windows Chocolatey installs only packages of templates, whose names
// end in .template. A
// reader and a stranger cannot publish, a wrong credential and a stranger get
// nothing, and another tenant's equal names hold other files. A denied version
// leaves the older one, an unlisted one is found no more but still restored by
// a project that names it, and a retired one is gone until it is restored.
func TestNuGetRepositoriesWithStockNuGetExeAndChocolatey(t *testing.T) {
	p, done := newReplicationPairWith(t, "nuget-mono-other", true)
	defer done()
	base := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.s.PublicURL = base
	c := startMonoClient(t, base, p.caFile)

	const feed = "vault"
	origin := p.base + "/nuget/" + feed + "/"
	p.s.UpstreamCredentials[p.source.Tenant+"/vault-reader"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: origin}
	remote := func(resource string) *upstream.Config {
		return &upstream.Config{URL: origin + resource, Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "vault-reader"}
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: feed, Format: "nuget", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "local", Format: "nuget", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mirror", Format: "nuget", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{Upstream: remote("flat/"), NuGetRegistration: remote("registration/"), NuGetSearch: remote("query"),
			Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 60, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: "all", Format: "nuget", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"local", "mirror"}}})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: feed, Format: "nuget", Mode: "hosted", Access: "tenant"})
	writer, reader := grantActor(t, p.ownerDSN, p.source.Tenant, "mono-writer", "writer"), provisionReader(t, p, "mono-reader")
	stranger := grantActor(t, p.ownerDSN, p.source.Tenant, "mono-stranger", "writer")
	galleryGrant(t, p.s, p.source, feed, "mono-writer", true, true)
	galleryGrant(t, p.s, p.source, feed, "mono-reader", true, false)

	// Each client packs and publishes with its own commands.
	publish := map[string]func(token, endpoint, id, version, text, dependency string) (string, error){
		"nuget.exe": func(token, endpoint, id, version, text, dependency string) (string, error) {
			h := c.home(token, endpoint)
			h.packageFiles(id, version, text, dependency, "tools")
			if out, err := h.run("nuget pack " + id + ".nuspec -OutputDirectory . -NoDefaultExcludes"); err != nil {
				t.Fatal("nuget pack", err, out)
			}
			return h.run("nuget push " + id + "." + version + `.nupkg -Source cratectl -ApiKey "$TOKEN" -ConfigFile NuGet.Config`)
		},
		"choco": func(token, endpoint, id, version, text, dependency string) (string, error) {
			h := c.chocolatey(token, endpoint)
			h.packageFiles(id, version, text, dependency, "templates")
			if out, err := h.run("choco pack " + id + ".nuspec"); err != nil {
				t.Fatal("choco pack", err, out)
			}
			return h.run("choco push " + id + "." + version + `.nupkg --source="$FEED" --api-key="$TOKEN"`)
		},
	}
	// install returns the text of the words package that came with the app. An
	// empty version means the newest.
	install := map[string]func(token, endpoint, app, words, version string) (string, error){
		"nuget.exe": func(token, endpoint, app, words, version string) (string, error) {
			if version != "" {
				version = " -Version " + version
			}
			return c.home(token, endpoint).run("nuget install " + app + version + " -Source cratectl -ConfigFile NuGet.Config -OutputDirectory packages -DependencyVersion Highest >log 2>&1 || { cat log; exit 1; }\ncat packages/" + words + ".*/tools/words.txt")
		},
		"choco": func(token, endpoint, app, words, version string) (string, error) {
			if version != "" {
				version = " --version=" + version
			}
			return c.chocolatey(token, endpoint).run("choco install " + app + version + ` --source=cratectl --yes --skip-powershell --no-progress >log 2>&1 || { cat log; exit 1; }` + "\ncat \"$ChocolateyInstall/lib/" + words + "/templates/words.txt\"")
		},
	}
	search := map[string]func(token, endpoint, id string) string{
		"nuget.exe": func(token, endpoint, id string) string {
			out, err := c.home(token, endpoint).run("nuget search " + id + " -Source cratectl")
			if err != nil {
				t.Fatal("nuget search", err, out)
			}
			return out
		},
		"choco": func(token, endpoint, id string) string {
			out, err := c.chocolatey(token, endpoint).run("choco search " + id + " --source=cratectl --limit-output")
			if err != nil {
				t.Fatal("choco search", err, out)
			}
			return strings.ReplaceAll(out, "|", " | ")
		},
	}
	for _, client := range []string{"nuget.exe", "choco"} {
		words, app := "Cratectl.Words", "Cratectl.App"
		if client == "choco" {
			words, app = "cratectl-words.template", "cratectl-app.template"
		}
		says := func(stage, token, endpoint, version, want string) {
			t.Helper()
			if got, err := install[client](token, endpoint, app, words, version); err != nil || got != want {
				t.Fatalf("%s: %s installed %.60q through %s, want %q: %v\n%.3000s", stage, client, got, endpoint, want, err, got)
			}
		}
		refused := func(stage, token, endpoint string) {
			t.Helper()
			if got, err := install[client](token, endpoint, app, words, ""); err == nil {
				t.Fatalf("%s: %s installed %.300q through %s", stage, client, got, endpoint)
			}
		}
		for who, token := range map[string]string{"a reader": reader, "a stranger": stranger} {
			if out, err := publish[client](token, feed, words, "9.0.0", "intruder", ""); err == nil || !strings.Contains(out, "403") {
				t.Fatal(client, "published for", who, err, out)
			}
		}
		for _, release := range [][4]string{{words, "1.0.0", "words one", ""}, {app, "1.0.0", "app one", words}, {words, "1.1.0", "words two", ""}} {
			if out, err := publish[client](writer, feed, release[0], release[1], release[2], release[3]); err != nil {
				t.Fatal(client, "publish", release, err, out)
			}
		}
		if out, err := publish[client](writer, feed, words, "1.1.0", "words replaced", ""); err == nil || !strings.Contains(out, "409") {
			t.Fatal(client, "replaced a version", err, out)
		}
		if out, err := publish[client](p.replicaAdmin, feed, words, "1.1.0", "the other tenant's words", ""); err != nil {
			t.Fatal(client, "publish in the other tenant", err, out)
		}
		for _, endpoint := range []string{feed, "mirror", "all"} {
			says("the newest", reader, endpoint, "", "words two")
			if out := search[client](reader, endpoint, words); !strings.Contains(out, words+" | 1.1.0") {
				t.Fatal(client, "search through", endpoint, out)
			}
		}
		refused("a wrong credential", "not-a-valid-token-for-this-feed-0000", feed)
		refused("a stranger", stranger, feed)
		refused("the other tenant has no such application", p.replicaReader, feed)

		// The first member of the group owns a package of its name whole.
		if out, err := publish[client](p.sourceOwner, "local", words, "1.0.5", "the local words", ""); err != nil {
			t.Fatal(client, "publish locally", err, out)
		}
		says("a package that the first member owns", reader, "all", "", "the local words")

		path := store.NuGetPath(strings.ToLower(words), "1.1.0")
		digest := p.artifacts(feed)[path]
		if digest == "" {
			t.Fatal("the stored package", path, p.artifacts(feed))
		}
		p.deny(feed, path, digest)
		says("a denied version", reader, feed, "", "words one")
		if err := p.s.DB.Tx(t.Context(), p.source, true, func(tx pgx.Tx) error {
			_, err := store.Decide(t.Context(), tx, p.source, feed, path, digest, "allowed")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		says("a version allowed again", reader, feed, "", "words two")

		lifecycle := func(action string) {
			t.Helper()
			state, err := p.s.DB.ArtifactState(t.Context(), p.source, feed, path)
			if err != nil {
				t.Fatal(err)
			}
			if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/repositories/"+feed+"/artifacts/lifecycle", fmt.Sprintf(`{"path":%q,"digest":%q,"action":%q,"expected_revision":%d,"reason":"a journey"}`, path, digest, action, state.Revision),
				"Idempotency-Key", client+"-mono-"+action); w.Code != 200 {
				t.Fatal(action, w.Code, w.Body.String())
			}
		}
		lifecycle("delete")
		says("a retired version", reader, feed, "", "words one")
		lifecycle("restore")
		says("a restored version", reader, feed, "", "words two")
	}

	// What an unlisted version is to a project that names it.
	h := c.home(writer, feed)
	if out, err := h.run(`nuget delete Cratectl.Words 1.1.0 -Source cratectl -ApiKey "$TOKEN" -ConfigFile NuGet.Config`); err != nil {
		t.Fatal("nuget delete", err, out)
	}
	if out := search["nuget.exe"](reader, feed, "Cratectl.Words"); !strings.Contains(out, "Cratectl.Words | 1.0.0") {
		t.Fatal("search after unlisting", out)
	}
	h = c.home(reader, feed)
	if out, err := h.run(`echo '<packages><package id="Cratectl.Words" version="1.1.0" targetFramework="net48" /></packages>' > packages.config
nuget restore packages.config -PackagesDirectory packages -ConfigFile NuGet.Config >log 2>&1 || { cat log; exit 1; }
cat packages/Cratectl.Words.1.1.0/tools/words.txt`); err != nil || out != "words two" {
		t.Fatal("nuget restore of an unlisted version", err, out)
	}

	// Chocolatey finds what is outdated on a machine and upgrades it.
	h = c.chocolatey(reader, feed)
	if out, err := h.run(`choco install cratectl-words.template --version=1.0.0 --source=cratectl --yes --skip-powershell --no-progress >log 2>&1 || { cat log; exit 1; }
choco outdated --source=cratectl --limit-output
choco upgrade cratectl-words.template --source=cratectl --yes --skip-powershell --no-progress >log 2>&1 || { cat log; exit 1; }
choco list --limit-output
cat "$ChocolateyInstall/lib/cratectl-words.template/templates/words.txt"`); err != nil || !strings.Contains(out, "cratectl-words.template|1.0.0|1.1.0|false") || !strings.Contains(out, "cratectl-words.template|1.1.0\n") || !strings.HasSuffix(out, "words two") {
		t.Fatal("choco upgrade", err, out)
	}
}
