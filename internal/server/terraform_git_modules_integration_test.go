//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/tfmodule"
	"ctlplne.dev/cratectl/internal/upstream"
)

// A Terraform proxy caches modules kept in git as their host's archives
// (ADR 0210). The remote registry answers, as registry.terraform.io and
// registry.opentofu.org do, go-getter git locations: a commit for 1.0.0, and
// a tag with a module directory for 1.1.0. The git host has GitHub's archive
// layout, redirecting archives to another path as GitHub redirects to
// codeload. Stock OpenTofu, and Terraform when present, install and apply
// both versions through the proxy, reading the module from the directory the
// proxy names in its download location; the cached archive is the host's
// bytes and is never fetched again. A branch-like ref that is no tag, a host
// outside the proxy's git archive hosts and a proxy without them are refused,
// and a denial of the cached archive stops installs.
func TestTerraformProxyCachesGitModulesWithStockOpenTofu(t *testing.T) {
	clients := iacClients(t)
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "tf-git-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	// The git host serves GitHub-shaped archives: a pax global header with
	// the commit, then one top directory named after the repository and ref.
	const commit = "e226cc15a7b8f62fd0e108792fea66fa85bcb4b9"
	gitArchive := func(top string, files map[string]string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		w := tar.NewWriter(z)
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": commit}}); err != nil {
			t.Fatal(err)
		}
		_ = w.WriteHeader(&tar.Header{Name: top + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		for _, dir := range []string{"modules", "modules/subnet"} {
			_ = w.WriteHeader(&tar.Header{Name: top + "/" + dir + "/", Typeflag: tar.TypeDir, Mode: 0o755})
		}
		for _, name := range []string{"README.md", "main.tf", "modules/subnet/main.tf"} {
			body := files[name]
			if err := w.WriteHeader(&tar.Header{Name: top + "/" + name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			_, _ = w.Write([]byte(body))
		}
		if w.Close() != nil || z.Close() != nil {
			t.Fatal("archive")
		}
		return out.Bytes()
	}
	atCommit := gitArchive("terraform-aws-network-"+commit, map[string]string{"README.md": "# network\n",
		"main.tf":                "output \"name\" {\n  value = \"network at a commit\"\n}\n",
		"modules/subnet/main.tf": "output \"name\" {\n  value = \"subnet at a commit\"\n}\n"})
	atTag := gitArchive("terraform-aws-network-1.1.0", map[string]string{"README.md": "# network\n",
		"main.tf":                "output \"name\" {\n  value = \"network at v1.1.0\"\n}\n",
		"modules/subnet/main.tf": "output \"name\" {\n  value = \"subnet at v1.1.0\"\n}\n"})
	var archiveReads atomic.Int64
	git := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/acme/terraform-aws-network/archive/" + commit + ".tar.gz":
			http.Redirect(w, r, "/codeload/acme/terraform-aws-network/tar.gz/"+commit, http.StatusFound)
		case "/codeload/acme/terraform-aws-network/tar.gz/" + commit:
			archiveReads.Add(1)
			w.Header().Set("Content-Type", "application/x-gzip")
			_, _ = w.Write(atCommit)
		case "/acme/terraform-aws-network/archive/refs/tags/v1.1.0.tar.gz":
			archiveReads.Add(1)
			w.Header().Set("Content-Type", "application/x-gzip")
			_, _ = w.Write(atTag)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer git.Close()
	if err := upstream.SetTrustRoots(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: git.Certificate().Raw})); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.SetTrustRoots(nil) }()
	gitHost := git.URL + "/"

	// The remote registry answers git locations, as public registries do.
	const originBase = "/origin/"
	locations := map[string]string{
		"1.0.0": "git::" + git.URL + "/acme/terraform-aws-network?ref=" + commit,
		"1.1.0": "git::" + git.URL + "/acme/terraform-aws-network.git//modules/subnet?ref=v1.1.0",
		"1.2.0": "git::" + git.URL + "/acme/terraform-aws-network?ref=main",
		"1.3.0": "git::https://git.example.invalid/acme/terraform-aws-network?ref=" + commit,
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		switch {
		case rest == ".well-known/terraform.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"modules.v1":"/origin/modules/"}`))
		case rest == "modules/acme/network/aws/versions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"modules":[{"versions":[{"version":"1.0.0"},{"version":"1.1.0"},{"version":"1.2.0"},{"version":"1.3.0"}]}]}`))
		case strings.HasPrefix(rest, "modules/acme/network/aws/") && strings.HasSuffix(rest, "/download"):
			location, ok := locations[strings.TrimSuffix(strings.TrimPrefix(rest, "modules/acme/network/aws/"), "/download")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("X-Terraform-Get", location)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	const proxy, plain = "tf-git", "tf-git-plain"
	settings := func(archives []string) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks},
			DownloadSources:   []upstream.Config{{URL: gitHost, Networks: s.PrivateUpstreamNetworks}},
			ModuleGitArchives: archives, Cache: store.CacheSettings{FreshSeconds: 60, StaleSeconds: 600, NegativeSeconds: 1}}
	}
	mavenRepositories(t, s, admin,
		store.Repository{Name: proxy, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant", Settings: settings([]string{gitHost})},
		store.Repository{Name: plain, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant", Settings: settings(nil)})

	// Each stock client installs and applies a configuration that uses the
	// module through the proxy.
	private := t.TempDir()
	clirc := filepath.Join(private, "clirc")
	if err := os.WriteFile(clirc, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+server.URL+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sockets, err := os.MkdirTemp("", "tfg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	apps := 0
	apply := func(client iacClient, repo, version string) (string, string, error) {
		t.Helper()
		apps++
		app := filepath.Join(private, "app", client.name+"-"+strings.Repeat("x", apps))
		body := "module \"network\" {\n  source  = \"" + host + "/" + repo + "__acme/network/aws\"\n  version = \"" + version + "\"\n}\n" +
			"output \"name\" {\n  value = module.network.name\n}\n"
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte(body), 0600) != nil {
			t.Fatal("configuration", err)
		}
		run := func(args ...string) (string, error) {
			var out bytes.Buffer
			cmd := exec.Command(client.path, args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
			cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(client.path), "HOME=" + private, "TMPDIR=" + sockets, "TF_CLI_CONFIG_FILE=" + clirc,
				"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
			err := cmd.Run()
			return out.String(), err
		}
		for _, args := range [][]string{{"init", "-input=false", "-no-color"}, {"apply", "-auto-approve", "-input=false", "-no-color"}} {
			if out, err := run(args...); err != nil {
				return "", out, err
			}
		}
		out, err := run("output", "-raw", "name")
		return strings.TrimSpace(out), out, err
	}
	cached := func(repo, version string) (store.Artifact, store.TerraformModule) {
		t.Helper()
		a, err := s.DB.TerraformProxyCached(ctx, admin, repo, tfmodule.ArchivePath(tfmodule.Address{Namespace: "acme", Name: "network", System: "aws"}, version))
		if err != nil {
			t.Fatal("cached module", repo, version, err)
		}
		module, err := store.ValidateTerraformModuleArtifact(a)
		if err != nil {
			t.Fatal("cached module record", repo, version, err)
		}
		return a, module
	}
	for _, client := range clients {
		for version, want := range map[string]string{"1.0.0": "network at a commit", "1.1.0": "subnet at v1.1.0"} {
			if got, out, err := apply(client, proxy, version); err != nil || got != want {
				t.Fatal(client.name, "apply a git module through the proxy", version, err, got, out)
			}
		}
		t.Log("applied git modules through the proxy with", client.name)
	}
	first, module := cached(proxy, "1.0.0")
	if first.Digest != crypt.Digest(atCommit) || module.Source != locations["1.0.0"] || module.Dir != "terraform-aws-network-"+commit {
		t.Fatal("the commit's cached archive", first.Digest, module)
	}
	if tagged, module := cached(proxy, "1.1.0"); tagged.Digest != crypt.Digest(atTag) || module.Dir != "terraform-aws-network-1.1.0/modules/subnet" ||
		strings.Join(module.RootFiles, ",") != "main.tf" {
		t.Fatal("the tag's cached archive", tagged.Digest, module)
	}
	if reads := archiveReads.Load(); reads != 2 {
		t.Fatal("cached archives were fetched again", reads)
	}

	// Refused: a ref that is no tag (branches move), a host outside the
	// proxy's git archive hosts, and git locations on a proxy without them.
	client := clients[0]
	for _, refused := range []struct{ repo, version, reason string }{
		{proxy, "1.2.0", "upstream_rejected_request"},
		{proxy, "1.3.0", "upstream_terraform_location_unsupported"},
		{plain, "1.0.0", "upstream_terraform_location_unsupported"},
	} {
		if got, out, err := apply(client, refused.repo, refused.version); err == nil {
			t.Fatal("installed an unarchivable git module", refused, got, out)
		}
		path := tfmodule.ArchivePath(tfmodule.Address{Namespace: "acme", Name: "network", System: "aws"}, refused.version)
		if r, err := s.DB.Retrieval(ctx, admin, refused.repo, path); err != nil || r.LastError != refused.reason {
			t.Fatal("refusal reason", refused, r.LastError, err)
		}
	}

	// A denial of the cached archive stops installs.
	decision, _ := json.Marshal(map[string]string{"path": first.Path, "digest": first.Digest, "decision": "denied"})
	if w := nugetHTTP(t, s, owner, http.MethodPut, "/api/v1/repositories/"+proxy+"/decisions", decision, "application/json",
		"Idempotency-Key", "tf-git-deny"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	if got, out, err := apply(client, proxy, "1.0.0"); err == nil {
		t.Fatal("installed a denied git module", got, out)
	}
}

// The same through the public registries: Terraform proxies of
// registry.opentofu.org and registry.terraform.io, with github.com and
// codeload.github.com as download sources and github.com as their module git
// archive host, serve cloudposse/label/null 0.25.0, which both registries
// answer as a GitHub commit. Stock OpenTofu, and Terraform when present,
// apply a configuration using it through each proxy, and each cached archive
// is GitHub's own archive of that commit.
func TestTerraformProxyOfThePublicRegistriesServesGitModulesWithStockOpenTofu(t *testing.T) {
	if publicJourney(t) {
		return
	}
	clients := iacClients(t)
	s, database, _, admin := schemaServer(t)
	ctx := context.Background()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "tf-public-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	const commit = "488ab91e34a24a86957e397d9f7262ec5925586a"
	proxies := map[string]string{"tf-opentofu": "https://registry.opentofu.org/", "tf-hashicorp": "https://registry.terraform.io/"}
	for name, registry := range proxies {
		mavenRepositories(t, s, admin, store.Repository{Name: name, Format: store.TerraformFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: registry, Networks: public},
				DownloadSources:   []upstream.Config{{URL: "https://github.com/", Networks: public}, {URL: "https://codeload.github.com/", Networks: public}},
				ModuleGitArchives: []string{"https://github.com/"}, Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	private := t.TempDir()
	clirc := filepath.Join(private, "clirc")
	if err := os.WriteFile(clirc, []byte("host \""+host+"\" {\n  services = {\n    \"modules.v1\" = \""+server.URL+"/terraform/_/modules/\"\n  }\n}\n"+
		"credentials \""+host+"\" {\n  token = \""+reader+"\"\n}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sockets, err := os.MkdirTemp("", "tfp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	for _, client := range clients {
		for name := range proxies {
			app := filepath.Join(private, client.name+"-"+name)
			body := "module \"label\" {\n  source    = \"" + host + "/" + name + "__cloudposse/label/null\"\n  version   = \"0.25.0\"\n  namespace = \"eg\"\n  name      = \"app\"\n}\n" +
				"output \"id\" {\n  value = module.label.id\n}\n"
			if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "main.tf"), []byte(body), 0600) != nil {
				t.Fatal("configuration", err)
			}
			var got string
			for _, args := range [][]string{{"init", "-input=false", "-no-color"}, {"apply", "-auto-approve", "-input=false", "-no-color"}, {"output", "-raw", "id"}} {
				var out bytes.Buffer
				cmd := exec.Command(client.path, args...)
				cmd.Dir, cmd.Stdout, cmd.Stderr = app, &out, &out
				cmd.Env = []string{"PATH=/usr/bin:/bin:" + filepath.Dir(client.path), "HOME=" + private, "TMPDIR=" + sockets, "TF_CLI_CONFIG_FILE=" + clirc,
					"TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "NO_PROXY=*", "no_proxy=*"}
				if err := cmd.Run(); err != nil {
					t.Fatal(client.name, name, args, err, out.String())
				}
				got = strings.TrimSpace(out.String())
			}
			if got != "eg-app" {
				t.Fatal(client.name, name, "module output", got)
			}
			t.Log("applied cloudposse/label/null 0.25.0 through", name, "with", client.name)
		}
	}
	// Each cached archive is GitHub's own archive of the commit.
	response, err := http.Get("https://github.com/cloudposse/terraform-null-label/archive/" + commit + ".tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	var github bytes.Buffer
	_, err = github.ReadFrom(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatal("GitHub's archive", response.StatusCode, err)
	}
	for name := range proxies {
		a, err := s.DB.TerraformProxyCached(ctx, admin, name, tfmodule.ArchivePath(tfmodule.Address{Namespace: "cloudposse", Name: "label", System: "null"}, "0.25.0"))
		var module store.TerraformModule
		if err == nil {
			module, err = store.ValidateTerraformModuleArtifact(a)
		}
		if err != nil || a.Digest != crypt.Digest(github.Bytes()) || module.Dir != "terraform-null-label-"+commit ||
			module.Source != "git::https://github.com/cloudposse/terraform-null-label?ref="+commit {
			t.Fatal("cached archive", name, err, a.Digest, module)
		}
	}
}
