//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const chefMotd = "Hello from a governed Chef repository\n"

// chefFixture is a Chef repository with app 1.2.0 depending on base 1.0.0.
type chefFixture struct {
	t                     *testing.T
	p                     *replicationPair
	repo, market, private string
	curl, berks           string
	env                   []string
	base, app             []byte
	runs                  int
}

func chefCookbooks(t *testing.T, motd string) ([]byte, []byte) {
	base := puppetRelease(t, "base", map[string]string{"metadata.json": `{"name": "base", "version": "1.0.0", "dependencies": {}}`, "recipes/default.rb": "log 'base'\n"})
	app := puppetRelease(t, "app", map[string]string{
		"metadata.json":      `{"name": "app", "version": "1.2.0", "dependencies": {"base": ">= 1.0"}}`,
		"recipes/default.rb": "log 'app'\n",
		"files/motd.txt":     motd,
	})
	return base, app
}

// newChefFixture creates repo (unless access is empty) and publishes both
// cookbooks to it as the source owner.
func newChefFixture(t *testing.T, p *replicationPair, repo, access string) *chefFixture {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	berks, env := berksClient(t)
	if access != "" {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.ChefFormat, Mode: "hosted", Access: access})
	}
	f := &chefFixture{t: t, p: p, repo: repo, market: p.base + "/chef/" + repo, private: t.TempDir(), curl: curl, berks: berks, env: env}
	f.base, f.app = chefCookbooks(t, chefMotd)
	f.publish(p.sourceOwner, f.market, f.base, f.app)
	return f
}

func (f *chefFixture) publish(token, market string, base, app []byte) {
	f.t.Helper()
	for path, body := range map[string][]byte{"cookbooks/base/1.0.0/base-1.0.0.tar.gz": base, "cookbooks/app/1.2.0/app-1.2.0.tar.gz": app} {
		if code, _ := f.request(token, "PUT", market+"/"+path, body); code != "201" {
			f.t.Fatal("publish", market, path, code)
		}
	}
}

func (f *chefFixture) request(token, method, target string, body []byte) (string, string) {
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

// install runs stock berks install and vendor for app and returns its motd,
// or Berkshelf's output when it fails.
func (f *chefFixture) install(token, market string) (string, error) {
	f.t.Helper()
	f.runs++
	dir := filepath.Join(f.private, "consumer-"+strconv.Itoa(f.runs))
	if err := os.MkdirAll(dir, 0700); err != nil {
		f.t.Fatal(err)
	}
	source := strings.Replace(market, "http://", "http://token:#{ENV.fetch('CRATECTL_TOKEN')}@", 1)
	if err := os.WriteFile(filepath.Join(dir, "Berksfile"), []byte("source \""+source+"\"\ncookbook \"app\", \"1.2.0\"\n"), 0600); err != nil {
		f.t.Fatal(err)
	}
	var out bytes.Buffer
	run := func(args ...string) error {
		cmd := exec.Command(f.berks, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + f.private, "BERKSHELF_PATH=" + filepath.Join(dir, "berkshelf"), "CRATECTL_TOKEN=" + token,
			"NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}, f.env...)
		return cmd.Run()
	}
	vendor := filepath.Join(dir, "vendor")
	if err := run("install"); err != nil {
		return out.String(), err
	}
	if err := run("vendor", vendor); err != nil {
		return out.String(), err
	}
	if _, err := os.Stat(filepath.Join(vendor, "base", "recipes", "default.rb")); err != nil {
		return out.String(), err
	}
	got, err := os.ReadFile(filepath.Join(vendor, "app", "files", "motd.txt"))
	return string(got), err
}

// A restricted Chef repository serves stock Berkshelf only with a current
// grant; anonymous, ungranted and unknown credentials are refused, a reader
// cannot publish, revoking the grant refuses the next install until it is
// restored, revoking the credential refuses it for good, and another
// tenant's repository of the same name is separate.
func TestChefRepositoryAuthorizationWithStockBerkshelf(t *testing.T) {
	p, done := newReplicationPair(t, "chef-authz-other")
	defer done()
	f := newChefFixture(t, p, "marketprivate", "restricted")
	granted, ungranted := provisionReader(t, p, "chef-granted"), provisionReader(t, p, "chef-ungranted")
	grant := func(read bool, key string) {
		t.Helper()
		if w := lifecycleHTTP(t, p.s, p.sourceOwner)("PUT", "/api/v1/repositories/"+f.repo+"/grants", map[string]any{"actor": "chef-granted", "read": read}, key); w.Code != 200 {
			t.Fatal("grant", w.Code, w.Body.String())
		}
	}
	grant(true, "chef-grant-read")
	if got, err := f.install(granted, f.market); err != nil || got != chefMotd {
		t.Fatal("granted install", err, got)
	}
	for name, token := range map[string]string{"anonymous": "", "ungranted": ungranted, "unknown": strings.Repeat("A", 43)} {
		if code, _ := f.request(token, "GET", f.market+"/universe", nil); code == "200" {
			t.Fatal(name+" read universe", code)
		}
	}
	if code, _ := f.request(granted, "PUT", f.market+"/cookbooks/base/1.1.0/base-1.1.0.tar.gz", f.base); code != "403" {
		t.Fatal("a reader published", code)
	}
	grant(false, "chef-grant-revoke")
	if out, err := f.install(granted, f.market); err == nil {
		t.Fatal("installed after the grant was revoked", out)
	}
	grant(true, "chef-grant-restore")
	if got, err := f.install(granted, f.market); err != nil || got != chefMotd {
		t.Fatal("install after the grant was restored", err, got)
	}
	// Revoking the credential itself stops stock Berkshelf at once,
	// whatever its grant.
	if err := store.Revoke(context.Background(), p.ownerDSN, granted); err != nil {
		t.Fatal(err)
	}
	if out, err := f.install(granted, f.market); err == nil {
		t.Fatal("installed with a revoked credential", out)
	}
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: f.repo, Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
	if code, body := f.request(p.replicaReader, "GET", f.market+"/universe", nil); code != "200" || strings.TrimSpace(body) != "{}" {
		t.Fatal("another tenant saw this tenant's cookbooks", code, body)
	}
}

// Cookbooks are searched through the management API and the Supermarket's
// own search and cookbook endpoints with stock curl; a denied cookbook is
// hidden from readers, and another tenant finds none of this tenant's.
func TestChefRepositorySearchWithCurl(t *testing.T) {
	p, done := newReplicationPair(t, "chef-search-other")
	defer done()
	f := newChefFixture(t, p, "marketsearch", "tenant")
	reader := provisionReader(t, p, "chef-search-reader")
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
	if got := search("COOKBOOKS/APP/"); len(got) != 1 || got[0] != "cookbooks/app/1.2.0/app-1.2.0.tar.gz" {
		t.Fatal("search by cookbook", got)
	}
	if got := search("cookbooks/"); len(got) != 2 {
		t.Fatal("search every cookbook", got)
	}
	// The Supermarket's own search and cookbook endpoints, as knife
	// supermarket search and show read them, through stock curl.
	supermarket := func(token, query string) (string, []string) {
		t.Helper()
		code, body := f.request(token, "GET", f.market+"/api/v1/search?q="+url.QueryEscape(query), nil)
		var page struct {
			Total int
			Items []struct {
				Name     string `json:"cookbook_name"`
				Cookbook string
			}
		}
		names := []string{}
		if code != "200" {
			return code, names
		}
		if json.Unmarshal([]byte(body), &page) != nil || page.Total != len(page.Items) {
			t.Fatal("supermarket search", query, body)
		}
		for _, item := range page.Items {
			if !strings.HasSuffix(item.Cookbook, "/chef/"+f.repo+"/api/v1/cookbooks/"+item.Name) {
				t.Fatal("supermarket search link", item)
			}
			names = append(names, item.Name)
		}
		return code, names
	}
	if code, got := supermarket(reader, "APP"); code != "200" || strings.Join(got, ",") != "app" {
		t.Fatal("supermarket search by name", code, got)
	}
	if code, got := supermarket(reader, ""); code != "200" || strings.Join(got, ",") != "app,base" {
		t.Fatal("supermarket search of every cookbook", code, got)
	}
	if code, body := f.request(reader, "GET", f.market+"/api/v1/cookbooks/app", nil); code != "200" || !strings.Contains(body, `/api/v1/cookbooks/app/versions/1_2_0"`) {
		t.Fatal("one cookbook", code, body)
	}
	// Another tenant's repository of the same name holds nothing of this
	// tenant's.
	if code, got := supermarket(p.replicaReader, "app"); code != "404" || len(got) != 0 {
		t.Fatal("another tenant searched this tenant's cookbooks", code, got)
	}
	p.deny(f.repo, "cookbooks/app/1.2.0/app-1.2.0.tar.gz", crypt.Digest(f.app))
	if got := search("cookbooks/app/"); len(got) != 0 {
		t.Fatal("a denied cookbook was found by a reader", got)
	}
	if code, got := supermarket(reader, "app"); code != "200" || len(got) != 0 {
		t.Fatal("supermarket search found a denied cookbook", code, got)
	}
	if code, _ := f.request(reader, "GET", f.market+"/api/v1/cookbooks/app", nil); code != "404" {
		t.Fatal("a cookbook whose only version is denied", code)
	}
}

// Retiring a cookbook version removes it from Berkshelf's view; restoring
// needs the retained bytes and returns it. A keep-one retention policy leaves
// only each cookbook's newest version until a restore.
func TestChefRepositoryLifecycleWithStockBerkshelf(t *testing.T) {
	p, done := newReplicationPair(t, "chef-life-other")
	defer done()
	f := newChefFixture(t, p, "marketlife", "tenant")
	ctx := context.Background()
	path := "cookbooks/app/1.2.0/app-1.2.0.tar.gz"
	if got, err := f.install(p.sourceOwner, f.market); err != nil || got != chefMotd {
		t.Fatal("install before retirement", err, got)
	}
	state, err := p.s.DB.ArtifactState(ctx, p.source, f.repo, path)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "/api/v1/repositories/" + f.repo + "/artifacts/lifecycle"
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(f.app), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the owned fixture cookbook"}
	if w := api("PUT", endpoint, input, "chef-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	if code, body := f.request(p.sourceOwner, "GET", f.market+"/universe", nil); code != "200" || strings.Contains(body, `"app"`) {
		t.Fatal("a retired cookbook is still in universe", code, body)
	}
	if code, _ := f.request(p.sourceOwner, "PUT", f.market+"/"+path, f.app); code == "201" {
		t.Fatal("republished a retired cookbook", code)
	}
	if out, err := f.install(p.sourceOwner, f.market); err == nil {
		t.Fatal("installed a retired cookbook", out)
	}
	state, err = p.s.DB.ArtifactState(ctx, p.source, f.repo, path)
	if err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the verified fixture cookbook"
	file, err := p.s.Blobs.Open(p.source.Tenant, input.Digest)
	if err != nil {
		t.Fatal(err)
	}
	name := file.Name()
	_ = file.Close()
	if err := os.Rename(name, name+".cratectl-owned-unavailable"); err != nil {
		t.Fatal(err)
	}
	w := api("PUT", endpoint, input, "chef-restore")
	if err := os.Rename(name+".cratectl-owned-unavailable", name); err != nil {
		t.Fatal(err)
	}
	if w.Code != 503 {
		t.Fatal("restore without retained bytes", w.Code, w.Body.String())
	}
	if w := api("PUT", endpoint, input, "chef-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	if got, err := f.install(p.sourceOwner, f.market); err != nil || got != chefMotd {
		t.Fatal("install after restoration", err, got)
	}
	// Retention keeps each cookbook's newest version (ADR 0204): app 1.2.0,
	// which the Berksfile pins, and 1.1.0 leave universe, and Berkshelf
	// cannot install the pinned version, until it is restored.
	for _, v := range []string{"1.1.0", "2.0.0"} {
		app := puppetRelease(t, "app", map[string]string{
			"metadata.json":      `{"name": "app", "version": "` + v + `", "dependencies": {"base": ">= 1.0"}}`,
			"recipes/default.rb": "log 'app'\n",
			"files/motd.txt":     "app " + v + "\n",
		})
		if code, _ := f.request(p.sourceOwner, "PUT", f.market+"/cookbooks/app/"+v+"/app-"+v+".tar.gz", app); code != "201" {
			t.Fatal("publish", v, code)
		}
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, f.repo, 1)
	if progress["retired"] != int64(2) || items["cookbooks/app/2.0.0/app-2.0.0.tar.gz"].Status != "newest" || items[path].Status != "eligible" ||
		items["cookbooks/base/1.0.0/base-1.0.0.tar.gz"].Status != "newest" {
		t.Fatal("cookbook retention", progress, items)
	}
	if code, body := f.request(p.sourceOwner, "GET", f.market+"/universe", nil); code != "200" || !strings.Contains(body, `"2.0.0"`) || strings.Contains(body, `"1.2.0"`) || strings.Contains(body, `"1.1.0"`) {
		t.Fatal("universe after retention", code, body)
	}
	if out, err := f.install(p.sourceOwner, f.market); err == nil {
		t.Fatal("installed a retired cookbook version", out)
	}
	restoreRetired(t, p.s, p.sourceOwner, f.repo, items[path])
	if got, err := f.install(p.sourceOwner, f.market); err != nil || got != chefMotd {
		t.Fatal("install after a retired version was restored", err, got)
	}
}

// A replica in another tenant pulls the cookbooks, inspecting each itself,
// and stock Berkshelf installs from it; a source denial withdraws a cookbook
// so a fresh install fails.
func TestReplicationPullsChefCookbooksWithStockBerkshelf(t *testing.T) {
	replicationChefJourney(t, false)
}

// The same journey across two installations: the replica is its own server,
// database, object store and address, reaching the source only over the
// network with the source's feed credential.
func TestReplicationAcrossInstallationsChefCookbooksWithStockBerkshelf(t *testing.T) {
	replicationChefJourney(t, true)
}

func replicationChefJourney(t *testing.T, installations bool) {
	p, done := newReplicationPairOn(t, "chef-replica", false, installations)
	defer done()
	const repo = "marketrepl"
	p.repositories(repo, store.ChefFormat)
	f := newChefFixture(t, p, repo, "")
	if got := p.replicate(repo); got["copied"] != 2 {
		t.Fatal("first pass", got)
	}
	replica := p.rbase + "/chef/" + repo
	if got, err := f.install(p.replicaReader, replica); err != nil || got != chefMotd {
		t.Fatal("install from the replica", err, got)
	}
	if code, _ := f.request(p.replicaAdmin, "PUT", replica+"/cookbooks/base/1.1.0/base-1.1.0.tar.gz", f.base); code != "405" {
		t.Fatal("the replica accepted a publication", code)
	}
	p.deny(repo, "cookbooks/base/1.0.0/base-1.0.0.tar.gz", crypt.Digest(f.base))
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if out, err := f.install(p.replicaReader, replica); err == nil {
		t.Fatal("installed a dependency withdrawn at the source", out)
	}
}

// Two members both publish app with different files; a group serves each
// cookbook whole from its owner, never falling through after a denial.
func TestChefGroupServesEachCookbookFromItsOwnerWithStockBerkshelf(t *testing.T) {
	p, done := newReplicationPair(t, "chef-group-other")
	defer done()
	first := newChefFixture(t, p, "market-a", "tenant")
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "market-b", Format: store.ChefFormat, Mode: "hosted", Access: "tenant"})
	lowerBase, lowerApp := chefCookbooks(t, "Hello from the lower member\n")
	first.publish(p.sourceOwner, p.base+"/chef/market-b", lowerBase, lowerApp)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "market-group", Format: store.ChefFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"market-a", "market-b"}}})
	group := p.base + "/chef/market-group"
	if got, err := first.install(p.sourceOwner, group); err != nil || got != chefMotd {
		t.Fatal("install through the group", err, got)
	}
	if code, _ := first.request(p.sourceOwner, "PUT", group+"/cookbooks/app/9.0.0/app-9.0.0.tar.gz", lowerApp); code != "405" {
		t.Fatal("the group accepted a publication", code)
	}
	p.deny("market-a", "cookbooks/app/1.2.0/app-1.2.0.tar.gz", crypt.Digest(first.app))
	if code, body := first.request(p.sourceOwner, "GET", group+"/universe", nil); code != "200" || strings.Contains(body, `"app"`) {
		t.Fatal("the group fell through to the lower member", code, body)
	}
	if code, _ := first.request(p.sourceOwner, "GET", group+"/api/v1/cookbooks/app/versions/1_2_0/download", nil); code == "200" {
		t.Fatal("the group served the lower member's cookbook", code)
	}
}
