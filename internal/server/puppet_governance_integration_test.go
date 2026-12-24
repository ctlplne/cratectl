//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/puppetmod"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

const puppetMotd = "Hello from a governed Puppet repository\n"

// puppetFixture is a Puppet repository with acme-motd depending on acme-base.
type puppetFixture struct {
	t             *testing.T
	p             *replicationPair
	repo, forge   string
	private, curl string
	puppet        string
	env           []string
	base, motd    []byte
	installs      int
	// version pins the acme-motd release an install asks for; empty
	// installs the newest.
	version string
}

func puppetReleases(t *testing.T, motdText string) ([]byte, []byte) {
	base := puppetRelease(t, "acme-base-1.0.0", map[string]string{
		"metadata.json":     `{"name": "acme-base", "version": "1.0.0", "author": "acme", "license": "Apache-2.0", "summary": "Owned base fixture", "source": "https://example.test/base", "dependencies": []}`,
		"manifests/init.pp": "class base {}\n",
	})
	motd := puppetRelease(t, "acme-motd-1.2.0", map[string]string{
		"metadata.json":     `{"name": "acme-motd", "version": "1.2.0", "author": "acme", "license": "Apache-2.0", "summary": "Owned motd fixture", "source": "https://example.test/motd", "dependencies": [{"name": "acme/base", "version_requirement": ">= 1.0.0 < 2.0.0"}]}`,
		"manifests/init.pp": "class motd {}\n",
		"files/motd.txt":    motdText,
	})
	return base, motd
}

// newPuppetFixture creates repo (unless access is empty) and publishes both
// releases to it as the source owner.
func newPuppetFixture(t *testing.T, p *replicationPair, repo, access string) *puppetFixture {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	puppet, env := puppetClient(t)
	if access != "" {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.PuppetFormat, Mode: "hosted", Access: access})
	}
	f := &puppetFixture{t: t, p: p, repo: repo, forge: p.base + "/puppet/" + repo, private: t.TempDir(), curl: curl, puppet: puppet, env: env}
	f.base, f.motd = puppetReleases(t, puppetMotd)
	f.publish(p.sourceOwner, f.forge, f.base, f.motd)
	return f
}

func (f *puppetFixture) publish(token, forge string, base, motd []byte) {
	f.t.Helper()
	for path, body := range map[string][]byte{"v3/files/acme-base-1.0.0.tar.gz": base, "v3/files/acme-motd-1.2.0.tar.gz": motd} {
		if code, _ := f.request(token, "PUT", forge+"/"+path, body); code != "201" {
			f.t.Fatal("publish", forge, path, code)
		}
	}
}

func (f *puppetFixture) request(token, method, target string, body []byte) (string, string) {
	f.t.Helper()
	args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--request", method}
	if token != "" {
		header := filepath.Join(f.private, token[:8]+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			f.t.Fatal(err)
		}
		args = append(args, "--header", "@"+header)
	}
	if body != nil {
		file := filepath.Join(f.private, "upload.tar.gz")
		if err := os.WriteFile(file, body, 0600); err != nil {
			f.t.Fatal(err)
		}
		args = append(args, "--upload-file", file)
	}
	var out bytes.Buffer
	cmd := exec.Command(f.curl, append(args, target)...)
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil {
		f.t.Fatal("curl", err)
	}
	text := out.String()
	n := strings.LastIndexByte(text, '\n')
	return text[n+1:], text[:n]
}

// install runs stock puppet module install for acme-motd and returns the
// installed motd file, or the tool's output when it fails.
func (f *puppetFixture) install(token, forge string) (string, error) {
	f.t.Helper()
	f.installs++
	dir := filepath.Join(f.private, "install-"+strconv.Itoa(f.installs))
	target := filepath.Join(dir, "modules")
	var out bytes.Buffer
	args := []string{"module", "install", "acme-motd", "--module_repository", forge, "--target-dir", target,
		"--confdir", filepath.Join(dir, "conf"), "--vardir", filepath.Join(dir, "var"), "--codedir", filepath.Join(dir, "code"),
		"--logdir", filepath.Join(dir, "log"), "--rundir", filepath.Join(dir, "run"), "--forge_authorization", "Bearer " + token}
	if f.version != "" {
		args = append(args, "--version", f.version)
	}
	cmd := exec.Command(f.puppet, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = f.private, &out, &out
	cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + f.private, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C"}, f.env...)
	if err := cmd.Run(); err != nil {
		return out.String(), err
	}
	if _, err := os.Stat(filepath.Join(target, "base", "manifests", "init.pp")); err != nil {
		return out.String(), err
	}
	got, err := os.ReadFile(filepath.Join(target, "motd", "files", "motd.txt"))
	return string(got), err
}

// A restricted Puppet repository serves stock puppet only with a current
// grant; anonymous, ungranted and unknown credentials are refused, a reader
// cannot publish, revoking the grant refuses the next install until it is
// restored, revoking the credential refuses it for good, and another
// tenant's repository of the same name holds only its own modules.
func TestPuppetRepositoryAuthorizationWithStockPuppet(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-authz-other")
	defer done()
	f := newPuppetFixture(t, p, "forgeprivate", "restricted")
	granted, ungranted := provisionReader(t, p, "puppet-granted"), provisionReader(t, p, "puppet-ungranted")
	grant := func(read bool, key string) {
		t.Helper()
		if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+f.repo+"/grants", map[string]any{"actor": "puppet-granted", "read": read}, key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "puppet-grant-read")
	if got, err := f.install(granted, f.forge); err != nil || got != puppetMotd {
		t.Fatal("granted install", err, got)
	}
	for name, token := range map[string]string{"anonymous": "", "ungranted": ungranted, "unknown": strings.Repeat("A", 43)} {
		if code, _ := f.request(token, "GET", f.forge+"/v3/releases?module=acme-motd", nil); code == "200" {
			t.Fatal(name+" listed releases", code)
		}
	}
	if code, _ := f.request(granted, "PUT", f.forge+"/v3/files/acme-base-1.1.0.tar.gz", f.base); code != "403" {
		t.Fatal("a reader published", code)
	}
	grant(false, "puppet-grant-revoke")
	if out, err := f.install(granted, f.forge); err == nil {
		t.Fatal("installed after the grant was revoked", out)
	}
	grant(true, "puppet-grant-restore")
	if got, err := f.install(granted, f.forge); err != nil || got != puppetMotd {
		t.Fatal("install after the grant was restored", err, got)
	}
	// Revoking the credential itself stops stock puppet at once, whatever
	// its grant.
	if err := store.Revoke(context.Background(), p.ownerDSN, granted); err != nil {
		t.Fatal(err)
	}
	if out, err := f.install(granted, f.forge); err == nil {
		t.Fatal("installed with a revoked credential", out)
	}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: f.repo, Format: store.PuppetFormat, Mode: "hosted", Access: "tenant"})
	if code, body := f.request(p.replicaReader, "GET", f.forge+"/v3/releases?module=acme-motd", nil); code != "404" {
		t.Fatal("another tenant saw this tenant's module", code, body)
	}
}

// Puppet's module tool cannot search a private repository, so releases are
// searched through the management API and the Forge's v3 module search with
// stock curl; a denied release is hidden from readers, and another tenant
// finds none of this tenant's modules.
func TestPuppetRepositorySearchWithCurl(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-search-other")
	defer done()
	f := newPuppetFixture(t, p, "forgesearch", "tenant")
	reader := provisionReader(t, p, "puppet-search-reader")
	search := func(query string) []string {
		t.Helper()
		code, body := f.request(reader, "GET", p.base+"/api/v1/repositories/"+f.repo+"/artifacts?metadata=omit&q="+url.QueryEscape(query), nil)
		var page struct {
			Items []store.Artifact `json:"items"`
		}
		if code != "200" || json.Unmarshal([]byte(body), &page) != nil {
			t.Fatal("search", query, code, body)
		}
		paths := []string{}
		for _, a := range page.Items {
			paths = append(paths, a.Path)
		}
		return paths
	}
	if got := search("ACME-MOTD"); len(got) != 1 || got[0] != "v3/files/acme-motd-1.2.0.tar.gz" {
		t.Fatal("search by module name", got)
	}
	if got := search("acme-"); len(got) != 2 {
		t.Fatal("search by owner", got)
	}
	// The Forge's v3 module search, through stock curl: each module with
	// its newest consumable release.
	modules := func(token, query string) (string, map[string]string) {
		t.Helper()
		code, body := f.request(token, "GET", f.forge+"/v3/modules?query="+url.QueryEscape(query), nil)
		var page struct {
			Pagination struct{ Total int }
			Results    []struct {
				Slug           string
				CurrentRelease struct {
					Version    string
					FileSHA256 string `json:"file_sha256"`
				} `json:"current_release"`
			}
		}
		found := map[string]string{}
		if code != "200" {
			return code, found
		}
		if json.Unmarshal([]byte(body), &page) != nil || page.Pagination.Total != len(page.Results) {
			t.Fatal("module search", query, body)
		}
		for _, m := range page.Results {
			found[m.Slug] = m.CurrentRelease.Version + "@" + m.CurrentRelease.FileSHA256
		}
		return code, found
	}
	motd := "1.2.0@" + crypt.Digest(f.motd)
	if code, got := modules(reader, "MOTD"); code != "200" || len(got) != 1 || got["acme-motd"] != motd {
		t.Fatal("module search by name", code, got)
	}
	if code, got := modules(reader, "acme"); code != "200" || len(got) != 2 || got["acme-base"] != "1.0.0@"+crypt.Digest(f.base) {
		t.Fatal("module search by owner", code, got)
	}
	if code, got := modules(reader, "owned motd"); code != "200" || len(got) != 1 || got["acme-motd"] != motd {
		t.Fatal("module search by summary", code, got)
	}
	if code, body := f.request(reader, "GET", f.forge+"/v3/modules/acme-motd", nil); code != "200" || !strings.Contains(body, `"slug":"acme-motd"`) || !strings.Contains(body, `"version":"1.2.0"`) {
		t.Fatal("one module", code, body)
	}
	// Another tenant's repository of the same name holds nothing of this
	// tenant's.
	if code, got := modules(p.replicaReader, "motd"); code != "404" || len(got) != 0 {
		t.Fatal("another tenant searched this tenant's modules", code, got)
	}
	p.deny(f.repo, "v3/files/acme-motd-1.2.0.tar.gz", crypt.Digest(f.motd))
	if got := search("acme-motd"); len(got) != 0 {
		t.Fatal("a denied release was found by a reader", got)
	}
	if code, got := modules(reader, "motd"); code != "200" || len(got) != 0 {
		t.Fatal("module search found a denied release", code, got)
	}
	if code, _ := f.request(reader, "GET", f.forge+"/v3/modules/acme-motd", nil); code != "404" {
		t.Fatal("a module whose only release is denied", code)
	}
}

// Retiring a release removes it from stock puppet's view; restoring needs the
// retained bytes and returns it. A keep-one retention policy leaves only each
// module's newest release until a restore.
func TestPuppetRepositoryLifecycleWithStockPuppet(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-life-other")
	defer done()
	f := newPuppetFixture(t, p, "forgelife", "tenant")
	ctx := context.Background()
	path := "v3/files/acme-motd-1.2.0.tar.gz"
	if got, err := f.install(p.sourceOwner, f.forge); err != nil || got != puppetMotd {
		t.Fatal("install before retirement", err, got)
	}
	state, err := p.s.DB.ArtifactState(ctx, p.source, f.repo, path)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v1/repositories/" + f.repo + "/artifacts/lifecycle"
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(f.motd), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the owned fixture release"}
	if w := api("PUT", endpoint, input, "puppet-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if code, _ := f.request(p.sourceOwner, "GET", f.forge+"/v3/releases?module=acme-motd", nil); code != "404" {
		t.Fatal("a retired release is still listed", code)
	}
	if code, _ := f.request(p.sourceOwner, "PUT", f.forge+"/"+path, f.motd); code == "201" {
		t.Fatal("republished a retired release", code)
	}
	if out, err := f.install(p.sourceOwner, f.forge); err == nil {
		t.Fatal("installed a retired release", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, f.repo, path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the verified fixture release"
	file, err := p.s.Blobs.Open(p.source.Tenant, input.Digest)
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	_ = file.Close()
	if err := os.Rename(name, name+".cratectl-owned-unavailable"); err != nil {
		t.Fatal(err)
	}
	w := api("PUT", endpoint, input, "puppet-restore")
	if err := os.Rename(name+".cratectl-owned-unavailable", name); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 {
		t.Fatal("restore without retained bytes", w.Code, w.Body.String())
	}
	if w := api("PUT", endpoint, input, "puppet-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if got, err := f.install(p.sourceOwner, f.forge); err != nil || got != puppetMotd {
		t.Fatal("install after restoration", err, got)
	}
	// Retention keeps each module's newest release (ADR 0204): acme-motd
	// 1.2.0 and 1.1.0 leave the releases listing, stock puppet installs
	// 2.0.0 and cannot install 1.2.0, until it is restored.
	for _, v := range []string{"1.1.0", "2.0.0"} {
		release := puppetRelease(t, "acme-motd-"+v, map[string]string{
			"metadata.json":     `{"name": "acme-motd", "version": "` + v + `", "author": "acme", "license": "Apache-2.0", "summary": "Owned motd fixture", "source": "https://example.test/motd", "dependencies": [{"name": "acme/base", "version_requirement": ">= 1.0.0 < 2.0.0"}]}`,
			"manifests/init.pp": "class motd {}\n",
			"files/motd.txt":    "motd " + v + "\n",
		})
		if code, _ := f.request(p.sourceOwner, "PUT", f.forge+"/v3/files/acme-motd-"+v+".tar.gz", release); code != "201" {
			t.Fatal("publish", v, code)
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, f.repo, 1)
	if progress["retired"] != int64(2) || items["v3/files/acme-motd-2.0.0.tar.gz"].Status != "newest" || items[path].Status != "eligible" ||
		items["v3/files/acme-base-1.0.0.tar.gz"].Status != "newest" {
		t.Fatal("release retention", progress, items)
	}
	if got, err := f.install(p.sourceOwner, f.forge); err != nil || got != "motd 2.0.0\n" {
		t.Fatal("install after retention", err, got)
	}
	f.version = "1.2.0"
	if out, err := f.install(p.sourceOwner, f.forge); err == nil {
		t.Fatal("installed a retired release", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, f.repo, items[path])
	if got, err := f.install(p.sourceOwner, f.forge); err != nil || got != puppetMotd {
		t.Fatal("install after a retired release was restored", err, got)
	}
}

// A replica in another tenant pulls the releases, inspecting each itself, and
// stock puppet installs from it; a source denial withdraws a release so a
// fresh install fails.
func TestReplicationPullsPuppetModulesWithStockPuppet(t *testing.T) {
	replicationPuppetJourney(t, false)
}

// The same journey across two installations: the replica is its own server,
// database, object store and address, reaching the source only over the
// network with the source's feed credential.
func TestReplicationAcrossInstallationsPuppetModulesWithStockPuppet(t *testing.T) {
	replicationPuppetJourney(t, true)
}

func replicationPuppetJourney(t *testing.T, installations bool) {
	p, done := newReplicationPairOn(t, "puppet-replica", false, installations)
	defer done()
	const repo = "forgerepl"
	p.repositories(repo, store.PuppetFormat)
	f := newPuppetFixture(t, p, repo, "")
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	replica := p.rbase + "/puppet/" + repo
	if got, err := f.install(p.replicaReader, replica); err != nil || got != puppetMotd {
		t.Fatal("install from the replica", err, got)
	}
	if code, _ := f.request(p.replicaAdmin, "PUT", replica+"/v3/files/acme-base-1.1.0.tar.gz", f.base); code != "405" {
		t.Fatal("the replica accepted a publication", code)
	}
	p.deny(repo, "v3/files/acme-base-1.0.0.tar.gz", crypt.Digest(f.base))
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := f.install(p.replicaReader, replica); err == nil {
		t.Fatal("installed a dependency withdrawn at the source", out)
	}
}

// Two members both publish acme-motd with different files; a group serves
// the module whole from the first. A denial there never falls through to the
// lower member, and the group refuses publication.
func TestPuppetGroupServesEachModuleFromItsOwnerWithStockPuppet(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-group-other")
	defer done()
	first := newPuppetFixture(t, p, "forge-a", "tenant")
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "forge-b", Format: store.PuppetFormat, Mode: "hosted", Access: "tenant"})
	lowerBase, lowerMotd := puppetReleases(t, "Hello from the lower member\n")
	first.publish(p.sourceOwner, p.base+"/puppet/forge-b", lowerBase, lowerMotd)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "forge-group", Format: store.PuppetFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"forge-a", "forge-b"}}})
	group := p.base + "/puppet/forge-group"
	if got, err := first.install(p.sourceOwner, group); err != nil || got != puppetMotd {
		t.Fatal("install through the group", err, got)
	}
	if code, _ := first.request(p.sourceOwner, "PUT", group+"/v3/files/acme-motd-9.0.0.tar.gz", lowerMotd); code != "405" {
		t.Fatal("the group accepted a publication", code)
	}
	p.deny("forge-a", "v3/files/acme-motd-1.2.0.tar.gz", crypt.Digest(first.motd))
	if code, body := first.request(p.sourceOwner, "GET", group+"/v3/releases?module=acme-motd", nil); code == "200" {
		t.Fatal("the group fell through to the lower member", body)
	}
	if code, _ := first.request(p.sourceOwner, "GET", group+"/v3/files/acme-motd-1.2.0.tar.gz", nil); code == "200" {
		t.Fatal("the group served the lower member's release", code)
	}
}

// A proxy in another tenant serves a hosted repository: it admits the
// upstream's releases, pins each archive by SHA-256, and stock puppet installs
// the module and its dependency through it. A locator for another digest is
// refused, the proxy refuses publication, and a denial of a proxied archive
// makes a fresh install fail.
func TestPuppetProxyServesVerifiedUpstreamReleasesWithStockPuppet(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-proxy-site")
	defer done()
	source := newPuppetFixture(t, p, "forgesrc", "tenant")
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "forge-proxy", Format: store.PuppetFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: source.forge + "/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-forge"},
			Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	proxy := p.base + "/puppet/forge-proxy"
	if got, err := source.install(p.replicaReader, proxy); err != nil || got != puppetMotd {
		t.Fatal("install through the proxy", err, got)
	}
	code, body := source.request(p.replicaReader, "GET", proxy+"/v3/releases?module=acme-motd", nil)
	digest := crypt.Digest(source.motd)
	locator := store.PuppetProxyFilePath(puppetmod.Coordinate{Owner: "acme", Name: "motd", Version: "1.2.0"}, digest)
	if code != "200" || !strings.Contains(body, `"/`+locator+`"`) {
		t.Fatal("the release listing is not pinned to the proxy", code, body)
	}
	other := store.PuppetProxyFilePath(puppetmod.Coordinate{Owner: "acme", Name: "motd", Version: "1.2.0"}, strings.Repeat("0", 64))
	if code, _ := source.request(p.replicaReader, "GET", proxy+"/"+other, nil); code == "200" {
		t.Fatal("served a locator the catalog does not name", code)
	}
	if code, _ := source.request(p.replicaAdmin, "PUT", proxy+"/v3/files/acme-motd-1.2.0.tar.gz", source.motd); code != "405" {
		t.Fatal("the proxy accepted a publication", code)
	}
	// A proxy that keeps nothing fresh installs from revalidated releases,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "forge-proxy", func(name string) {
		if got, err := source.install(p.replicaReader, p.base+"/puppet/"+name); err != nil || got != puppetMotd {
			t.Fatal("install through a never-fresh proxy", name, err, got)
		}
	})
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.replica, "forge-proxy", locator, digest, "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if out, err := source.install(p.replicaReader, proxy); err == nil {
		t.Fatal("installed a denied proxied release", out)
	}

	// Groups: a proxy member answers only for a module no hosted member
	// owns, so the remote never shadows a private module whatever the member
	// order; a namespace owner and the group's review bind it too.
	decide := func(path, digest, decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, "forge-proxy", path, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(locator, digest, "allowed")
	localBase := puppetRelease(t, "acme-base-1.0.0", map[string]string{
		"metadata.json":     `{"name": "acme-base", "version": "1.0.0", "author": "acme", "license": "Apache-2.0", "summary": "Private base fixture", "source": "https://example.test/base", "dependencies": []}`,
		"manifests/init.pp": "class base {}\n",
		"files/origin.txt":  "local\n",
	})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "forge-local", Format: store.PuppetFormat, Mode: "hosted", Access: "tenant"})
	if code, _ := source.request(p.replicaAdmin, "PUT", p.base+"/puppet/forge-local/v3/files/acme-base-1.0.0.tar.gz", localBase); code != "201" {
		t.Fatal("publish to the hosted member", code)
	}
	members := []string{"forge-proxy", "forge-local"}
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: "forge-all", Format: store.PuppetFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "forge-pinned", Format: store.PuppetFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"acme/motd/": "forge-local"}}},
		store.Repository{Name: "forge-reviewed", Format: store.PuppetFormat, Mode: "group", Access: "tenant", RequireReview: true,
			Settings: store.RepositorySettings{Members: []string{"forge-proxy"}}})
	if got, err := source.install(p.replicaReader, p.base+"/puppet/forge-all"); err != nil || got != puppetMotd {
		t.Fatal("install through a group listing the proxy before the hosted member", err, got)
	}
	if origin, err := os.ReadFile(filepath.Join(source.private, "install-"+strconv.Itoa(source.installs), "modules", "base", "files", "origin.txt")); err != nil || string(origin) != "local\n" {
		t.Fatal("the proxy member shadowed the hosted member's module", err)
	}
	base := store.PuppetProxyFilePath(puppetmod.Coordinate{Owner: "acme", Name: "base", Version: "1.0.0"}, crypt.Digest(source.base))
	if code, body := source.request(p.replicaReader, "GET", p.base+"/puppet/forge-all/v3/releases?module=acme-base", nil); code != "200" ||
		!strings.Contains(body, "Private base fixture") || strings.Contains(body, base) {
		t.Fatal("the group listed the proxy member's base", code, body)
	}
	if out, err := source.install(p.replicaReader, p.base+"/puppet/forge-pinned"); err == nil {
		t.Fatal("a module pinned to the hosted member was served from the proxy", out)
	}
	if out, err := source.install(p.replicaReader, p.base+"/puppet/forge-reviewed"); err == nil {
		t.Fatal("a reviewed group served an unreviewed proxy release", out)
	}
	decide(base, crypt.Digest(source.base), "allowed")
	if got, err := source.install(p.replicaReader, p.base+"/puppet/forge-reviewed"); err != nil || got != puppetMotd {
		t.Fatal("a reviewed group after the proxy releases were allowed", err, got)
	}
}

// Stock puppet installs a public module and its dependency from the Puppet
// Forge (https://forgeapi.puppet.com) through a cratectl proxy. The proxy
// pages the Forge's release listings with its own limit and offset (20 here,
// so both modules span several pages), never following the Forge's links,
// and pins each archive to the Forge's SHA-256. A local denial stops a fresh
// install until it is lifted.
func TestPuppetProxyOfThePublicForgeWithStockPuppet(t *testing.T) {
	if publicJourney(t) {
		return
	}
	p, done := newReplicationPair(t, "puppet-public-site")
	defer done()
	ctx := context.Background()
	var err error
	if p.s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	p.s.PuppetProxyPageSize = 20
	puppet, env := puppetClient(t)
	const proxy = "forge-public"
	public := []string{"0.0.0.0/0", "::/0"}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: proxy, Format: store.PuppetFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: "https://forgeapi.puppet.com/", Networks: public},
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	private := t.TempDir()
	installs := 0
	type installed struct{ Name, Version string }
	install := func() (map[string]string, string, error) {
		t.Helper()
		installs++
		dir := filepath.Join(private, "install-"+strconv.Itoa(installs))
		target := filepath.Join(dir, "modules")
		var out bytes.Buffer
		cmd := exec.Command(puppet, "module", "install", "puppetlabs-concat", "--version", "10.1.0", "--module_repository", p.base+"/puppet/"+proxy,
			"--target-dir", target, "--confdir", filepath.Join(dir, "conf"), "--vardir", filepath.Join(dir, "var"), "--codedir", filepath.Join(dir, "code"),
			"--logdir", filepath.Join(dir, "log"), "--rundir", filepath.Join(dir, "run"), "--forge_authorization", "Bearer "+p.replicaReader)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C"}, env...)
		if err := cmd.Run(); err != nil {
			return nil, out.String(), err
		}
		versions := map[string]string{}
		for _, module := range []string{"concat", "stdlib"} {
			var metadata installed
			data, err := os.ReadFile(filepath.Join(target, module, "metadata.json"))
			if err == nil {
				err = json.Unmarshal(data, &metadata)
			}
			if err != nil || metadata.Name != "puppetlabs-"+module {
				return nil, out.String(), errors.New("module " + module + " is not installed")
			}
			versions[module] = metadata.Version
		}
		return versions, out.String(), nil
	}
	versions, out, err := install()
	if err != nil || versions["concat"] != "10.1.0" {
		t.Fatal("puppet module install of a public module through the proxy", err, versions, out)
	}
	// The Forge's own record of each installed release is the reference.
	locators := map[string]string{}
	for module, version := range versions {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://forgeapi.puppet.com/v3/releases/puppetlabs-"+module+"-"+version, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal("the Forge's release", module, err)
		}
		var release struct {
			SHA256 string `json:"file_sha256"`
		}
		err = json.NewDecoder(response.Body).Decode(&release)
		response.Body.Close()
		if err != nil || len(release.SHA256) != 64 {
			t.Fatal("the Forge's release", module, version, err)
		}
		locator := store.PuppetProxyFilePath(puppetmod.Coordinate{Owner: "puppetlabs", Name: module, Version: version}, release.SHA256)
		cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, proxy, locator)
		if err != nil || cached.Digest != release.SHA256 {
			t.Fatal("the proxy did not cache the Forge's archive at its SHA-256", locator, err)
		}
		locators[module] = locator
	}
	// The proxy's own listing holds every release the Forge lists, across
	// the Forge's pages.
	for _, module := range []string{"concat", "stdlib"} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://forgeapi.puppet.com/v3/releases?"+url.Values{"module": {"puppetlabs-" + module}, "limit": {"1"}}.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		var upstreamTotal struct {
			Pagination struct {
				Total int `json:"total"`
			} `json:"pagination"`
		}
		err = json.NewDecoder(response.Body).Decode(&upstreamTotal)
		response.Body.Close()
		if err != nil || upstreamTotal.Pagination.Total <= 20 {
			t.Fatal("the Forge's listing does not span pages", module, upstreamTotal.Pagination.Total, err)
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/puppet/"+proxy+"/v3/releases?module=puppetlabs-"+module, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+p.replicaReader)
		response, err = http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		var listing struct {
			Results []json.RawMessage `json:"results"`
		}
		err = json.NewDecoder(response.Body).Decode(&listing)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || len(listing.Results) != upstreamTotal.Pagination.Total {
			t.Fatal("the proxy's listing differs from the Forge's", module, response.StatusCode, len(listing.Results), upstreamTotal.Pagination.Total, err)
		}
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			locator := locators["concat"]
			_, digest, _ := store.ParsePuppetProxyFilePath(locator)
			_, err := store.Decide(ctx, tx, p.replica, proxy, locator, digest, decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if _, out, err := install(); err == nil {
		t.Fatal("installed a denied public release", out)
	}
	decide("allowed")
	if _, out, err := install(); err != nil {
		t.Fatal("install after the denial was lifted", err, out)
	}
}

// Stock curl publishes releases through the Forge API's POST /v3/releases,
// with the archive as the multipart field file, the form the Forge API
// documents. The module and version come from the archive's metadata.json, the
// answer names the release, and stock puppet installs the module and its
// dependency. Publishing a version again conflicts, as on the Forge; a
// reader, an invalid archive, a missing file field and a group are refused.
func TestPuppetForgePublishWithStockCurlAndPuppet(t *testing.T) {
	p, done := newReplicationPair(t, "puppet-forge-publish")
	defer done()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	puppet, env := puppetClient(t)
	const repo, group = "forgepub", "forgepub-all"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.PuppetFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: group, Format: store.PuppetFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{repo}}})
	f := &puppetFixture{t: t, p: p, repo: repo, forge: p.base + "/puppet/" + repo, private: t.TempDir(), curl: curl, puppet: puppet, env: env}
	reader := provisionReader(t, p, "forge-publish-reader")
	f.base, f.motd = puppetReleases(t, puppetMotd)
	publish := func(token, target string, form ...string) (string, string) {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}"}
		if token != "" {
			header := filepath.Join(f.private, token[:8]+".header")
			if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--header", "@"+header)
		}
		for _, field := range form {
			args = append(args, "--form", field)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, target+"/v3/releases")...)
		cmd.Dir, cmd.Env, cmd.Stdout = f.private, []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		cut := strings.LastIndexByte(text, '\n')
		if cut < 0 {
			t.Fatal("curl wrote no status", text)
		}
		return text[cut+1:], strings.TrimSpace(text[:cut])
	}
	write := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(f.private, name), data, 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	base, motd := write("acme-base-1.0.0.tar.gz", f.base), write("acme-motd-1.2.0.tar.gz", f.motd)
	for _, c := range []struct{ file, slug string }{{base, "acme-base-1.0.0"}, {motd, "acme-motd-1.2.0"}} {
		code, body := publish(p.sourceOwner, f.forge, "file=@"+c.file)
		var answer struct {
			URI     string `json:"uri"`
			Slug    string `json:"slug"`
			FileURI string `json:"file_uri"`
		}
		if code != "201" || json.Unmarshal([]byte(body), &answer) != nil || answer.Slug != c.slug || answer.URI != "/v3/releases/"+c.slug ||
			answer.FileURI != "/v3/files/"+c.slug+".tar.gz" {
			t.Fatal("Forge publication", c.slug, code, body)
		}
	}
	if got, err := f.install(reader, f.forge); err != nil || got != puppetMotd {
		t.Fatal("puppet module install of Forge-published releases", err, got)
	}
	if got, err := f.install(reader, p.base+"/puppet/"+group); err != nil || got != puppetMotd {
		t.Fatal("puppet module install through a group", err, got)
	}
	if code, body := publish(p.sourceOwner, f.forge, "file=@"+motd); code != "409" {
		t.Fatal("a published version was published again", code, body)
	}
	other := write("other.tar.gz", puppetRelease(t, "acme-other-1.0.0", map[string]string{"metadata.json": `{"name": "Acme-other", "version": "1.0.0"}`}))
	for _, c := range []struct {
		token, target, want string
		form                []string
	}{
		{reader, f.forge, "403", []string{"file=@" + base}},
		{"", f.forge, "401", []string{"file=@" + base}},
		{p.sourceOwner, f.forge, "400", []string{"file=@" + other}},
		{p.sourceOwner, f.forge, "400", []string{"archive=@" + base}},
		{p.sourceOwner, p.base + "/puppet/" + group, "405", []string{"file=@" + base}},
	} {
		if code, body := publish(c.token, c.target, c.form...); code != c.want {
			t.Fatal("Forge publication", c.target, c.form, "answered", code, body, "want", c.want)
		}
	}
}
