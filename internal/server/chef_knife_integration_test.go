//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// cincWorkstationImage is Cinc Workstation 26.4.1, the community's build of
// Chef's tools, with knife 19.3.4. Its use needs no licence to be accepted.
const cincWorkstationImage = "docker.io/cincproject/workstation@sha256:61d32defaf2324cebe5d1eadf5fde54ec753774911b528a09d244e7602daf283"

// gzipTarMember reads one file of a compressed archive.
func gzipTarMember(raw []byte, member string) (string, error) {
	compressed, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	for archive := tar.NewReader(compressed); ; {
		header, err := archive.Next()
		if err != nil {
			return "", err
		}
		if header.Name == member {
			text, err := io.ReadAll(io.LimitReader(archive, 1<<20))
			return string(text), err
		}
	}
}

// Stock knife searches, lists, shows, downloads and installs cookbooks over HTTPS
// from a hosted repository, a proxy of it and a group, with the credential in the
// address of the Supermarket, where knife has a place for it. knife follows the
// addresses in the answers without the credential, so they carry a link sealed
// to it. Grants, denials, tenants and the end of the credential hold for both.
func TestChefRepositoriesWithStockKnife(t *testing.T) {
	docker := stockTool(t, "docker")
	p, done := newReplicationPairWith(t, "chef-knife-other", true)
	defer done()
	base := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.s.PublicURL = base
	p.s.UpstreamCredentials[p.source.Tenant+"/market-reader"] = UpstreamCredential{Value: p.sourceOwner, AllowedURL: p.base + "/chef/market/"}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "market", Format: store.ChefFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "local", Format: store.ChefFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mirror", Format: store.ChefFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: p.base + "/chef/market/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "market-reader"},
			Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 60, NegativeSeconds: 1, AllowNoStore: true}}},
		store.Repository{Name: "all", Format: store.ChefFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"local", "mirror"}}})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "market", Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
	cookbook := func(name, version, text, dependencies string) []byte {
		return puppetRelease(t, name, map[string]string{"metadata.json": `{"name": "` + name + `", "version": "` + version + `", "description": "Fixture ` + name + ` of the journeys", "maintainer": "Docs", "dependencies": {` + dependencies + `}}`,
			"recipes/default.rb": "log '" + name + "'\n", "files/motd.txt": text})
	}
	path := func(name, version string) string {
		return "cookbooks/" + name + "/" + version + "/" + name + "-" + version + ".tar.gz"
	}
	publish := func(token, repo, name, version, text, dependencies string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, token, "PUT", "/chef/"+repo+"/"+path(name, version), string(cookbook(name, version, text, dependencies))); w.Code != 201 {
			t.Fatal("publish", repo, name, version, w.Code, w.Body.String())
		}
	}
	publish(p.sourceOwner, "market", "base", "1.0.0", "base", "")
	publish(p.sourceOwner, "market", "app", "1.2.0", "app 1.2.0", `"base": ">= 1.0"`)
	publish(p.sourceOwner, "market", "app", "1.10.0", "app 1.10.0", `"base": ">= 1.0"`)
	publish(p.sourceOwner, "local", "own", "1.0.0", "own", "")
	publish(p.replicaAdmin, "market", "app", "1.10.0", "the other tenant's app", "")
	reader, stranger := provisionReader(t, p, "knife-reader"), provisionReader(t, p, "knife-stranger")
	galleryGrant(t, p.s, p.source, "market", "knife-reader", true, false)

	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(t.Context(), docker, args...).CombinedOutput()
		return string(out), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatal("docker", args[:min(len(args), 3)], err, out)
		}
		return out
	}
	suffix, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := run("images", "-q", cincWorkstationImage); err != nil || strings.TrimSpace(out) == "" {
		must("pull", "--quiet", cincWorkstationImage)
	}
	name := "cratectl-knife-" + strings.ToLower(strings.Trim(suffix[:12], "-_"))
	must("run", "--detach", "--rm", "--name", name, "--add-host", "example.com:host-gateway", cincWorkstationImage, "sleep", "1800")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", name).Run() })
	must("cp", p.caFile, name+":/root/ca.pem")
	must("exec", name, "sh", "-c", "mkdir -p /root/.cinc && chmod 644 /root/ca.pem && git config --global user.name cratectl && git config --global user.email fixtures@example.com")
	t.Log(strings.TrimSpace(must("exec", name, "knife", "--version")))
	// knife runs one command in a cookbook folder of its own, a Git repository as
	// its install command requires, with the credential in the configuration. It
	// returns what knife says and one file that it wrote.
	knife := func(token, repo, command, file string) (string, string, error) {
		t.Helper()
		site := strings.Replace(base, "https://", "https://token:"+url.QueryEscape(token)+"@", 1) + "/chef/" + repo
		config := lifecycleFile(t, t.TempDir(), "config.rb", []byte("ssl_ca_file '/root/ca.pem'\nssl_verify_mode :verify_peer\nchef_server_url '"+base+"/none'\ncookbook_path '/w'\nknife[:supermarket_site] = '"+site+"'\n"))
		must("cp", config, name+":/root/.cinc/config.rb")
		out, err := run("exec", name, "sh", "-c", "rm -rf /w && git init -q /w && cd /w && git commit -q --allow-empty -m start && knife supermarket "+command)
		out = strings.ReplaceAll(out, token, "[redacted]")
		if err != nil || file == "" {
			return out, "", err
		}
		local := filepath.Join(t.TempDir(), "file")
		if out, err := run("cp", name+":/w/"+file, local); err != nil {
			return out, "", err
		}
		return out, string(mustRead(t, local)), nil
	}
	motd := func(archive string) string {
		t.Helper()
		text, err := gzipTarMember([]byte(archive), "app/files/motd.txt")
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	for repo, listed := range map[string]string{"market": "app base", "mirror": "app base", "all": "app base own"} {
		if out, _, err := knife(reader, repo, "list", ""); err != nil || strings.Join(strings.Fields(out), " ") != listed {
			t.Fatal("knife supermarket list", repo, err, out)
		}
		if out, _, err := knife(reader, repo, "search app", ""); err != nil || !strings.Contains(out, base+"/chef/"+repo+"/api/v1/cookbooks/app") || strings.Contains(out, "cookbooks/base") {
			t.Fatal("knife supermarket search", repo, err, out)
		}
		if out, _, err := knife(reader, repo, "show app", ""); err != nil || !strings.Contains(out, "/versions/1_10_0") || !strings.Contains(out, "/versions/1_2_0") {
			t.Fatal("knife supermarket show", repo, err, out)
		}
		if out, archive, err := knife(reader, repo, "download app", "app-1.10.0.tar.gz"); err != nil || motd(archive) != "app 1.10.0" {
			t.Fatal("knife supermarket download of the newest", repo, err, out)
		}
		if out, archive, err := knife(reader, repo, "download app 1.2.0", "app-1.2.0.tar.gz"); err != nil || motd(archive) != "app 1.2.0" {
			t.Fatal("knife supermarket download of one version", repo, err, out)
		}
		if out, text, err := knife(reader, repo, "install app", "app/files/motd.txt"); err != nil || text != "app 1.10.0" || !strings.Contains(out, "Installing base") {
			t.Fatal("knife supermarket install with a dependency", repo, err, text, out)
		}
	}
	if out, _, err := knife(reader, "market", "search 'fixture own'", ""); err != nil || strings.TrimSpace(out) != "" {
		t.Fatal("a search in another repository", err, out)
	}
	for who, token := range map[string]string{"a stranger": stranger, "a wrong credential": "not-a-valid-token-for-this-market-000"} {
		if out, _, err := knife(token, "market", "download app", ""); err == nil {
			t.Fatal(who, "downloaded", out)
		}
	}
	if out, archive, err := knife(p.replicaReader, "market", "download app", "app-1.10.0.tar.gz"); err != nil || motd(archive) != "the other tenant's app" {
		t.Fatal("the other tenant's cookbook of the same name", err, out)
	}

	// A sealed link is worth no more than the credential that asked for it.
	link := func() string {
		t.Helper()
		var one struct {
			Latest string `json:"latest_version"`
		}
		if w := mavenHTTP(t, p.s, reader, "GET", "/chef/market/api/v1/cookbooks/app", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &one) != nil || !strings.HasPrefix(one.Latest, base+"/chef/_grant/") {
			t.Fatal("one cookbook", w.Code, w.Body.String())
		}
		return strings.TrimPrefix(one.Latest, base)
	}
	follow := func(address string, want int) string {
		t.Helper()
		w := mavenHTTP(t, p.s, "", "GET", address, "")
		if w.Code != want {
			t.Fatal("follow a link", w.Code, "want", want, w.Body.String())
		}
		return w.Body.String()
	}
	var version struct{ File string }
	if err := json.Unmarshal([]byte(follow(link(), 200)), &version); err != nil {
		t.Fatal(err)
	}
	archive := strings.TrimPrefix(version.File, base)
	if motd(follow(archive, 200)) != "app 1.10.0" {
		t.Fatal("the archive behind a link")
	}
	follow(strings.Replace(archive, "/_grant/g1.", "/_grant/g1.A", 1), 404)
	if w := mavenHTTP(t, p.s, "", "PUT", archive, "x"); w.Code != 405 {
		t.Fatal("a write through a link", w.Code)
	}
	old := link()
	p.deny("market", path("app", "1.10.0"), p.artifacts("market")[path("app", "1.10.0")])
	follow(old, 403)
	follow(archive, 403)
	if out, text, err := knife(reader, "market", "download app", "app-1.2.0.tar.gz"); err != nil || motd(text) != "app 1.2.0" {
		t.Fatal("after a denial", err, out)
	}
	current := link()
	galleryGrant(t, p.s, p.source, "market", "knife-reader", false, false)
	follow(current, 403)
	galleryGrant(t, p.s, p.source, "market", "knife-reader", true, false)
	follow(current, 200)
	if err := store.Revoke(t.Context(), p.ownerDSN, reader); err != nil {
		t.Fatal(err)
	}
	follow(current, 401)
}

// What knife asks for has bounds, and a reader sees why an order is refused.
func TestChefSupermarketAnswersAreBounded(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	mavenRepositories(t, s, admin, store.Repository{Name: "market", Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
	for _, name := range []string{"alpha", "beta", "gamma"} {
		body := puppetRelease(t, name, map[string]string{"metadata.json": `{"name": "` + name + `", "version": "1.0", "description": "` + strings.Repeat("words ", 30) + `"}`, "recipes/default.rb": ""})
		if w := mavenHTTP(t, s, token, "PUT", "/chef/market/cookbooks/"+name+"/1.0/"+name+"-1.0.tar.gz", string(body)); w.Code != 201 {
			t.Fatal(name, w.Code, w.Body.String())
		}
	}
	page := func(query string, want int) (string, int) {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/chef/market/api/v1/"+query, "")
		if w.Code != want {
			t.Fatal(query, w.Code, "want", want, w.Body.String())
		}
		var page struct {
			Total int
			Items []struct {
				Name string `json:"cookbook_name"`
			}
		}
		_ = json.Unmarshal(w.Body.Bytes(), &page)
		names := []string{}
		for _, item := range page.Items {
			names = append(names, item.Name)
		}
		return strings.Join(names, " "), page.Total
	}
	for query, want := range map[string]string{"cookbooks?items=9999999&start=0": "alpha beta gamma", "cookbooks?items=1&start=1": "beta", "cookbooks?start=3": "", "search?q=GAMMA&items=9999999&start=0": "gamma", "search?q=words+words&items=2": "alpha beta"} {
		if got, total := page(query, 200); got != want || total == 0 {
			t.Error(query, got, total)
		}
	}
	for _, query := range []string{"cookbooks?items=0", "cookbooks?items=-1", "cookbooks?items=99999999999999999999", "cookbooks?start=-1", "cookbooks?order=most_followed", "cookbooks?user=docs"} {
		page(query, 400)
	}
	page("cookbooks/UPPER%20case", 404)
	page("cookbooks/absent", 404)
	page("search?q="+strings.Repeat("a", 257), 404)
	s.NativeMetadataBytes = 512
	page("cookbooks?items=9999999", 503)
}
