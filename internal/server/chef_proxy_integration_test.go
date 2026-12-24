//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock Berkshelf installs cookbooks through a Chef proxy of another
// tenant's hosted Supermarket: the proxy caches the universe and each
// cookbook archive (checked against its metadata.json), refuses
// publication, a denial in the proxy's tenant refuses the archive until it
// is lifted, and a proxy that keeps nothing fresh revalidates and, with its
// source offline, serves its stale window.
func TestChefProxyWithStockBerkshelf(t *testing.T) {
	p, done := newReplicationPair(t, "chef-proxy-other")
	defer done()
	ctx := context.Background()
	f := newChefFixture(t, p, "chef-up", "tenant")
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "chef-proxy", Format: store.ChefFormat, Mode: "proxy", Access: "tenant",
		Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: p.base + "/chef/chef-up/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-chef"},
			Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	market := p.base + "/chef/chef-proxy"
	if got, err := f.install(p.replicaReader, market); err != nil || got != chefMotd {
		t.Fatal("berks install through the proxy", err, got)
	}
	for _, path := range []string{store.ChefUniversePath, "cookbooks/base/1.0.0/base-1.0.0.tar.gz", "cookbooks/app/1.2.0/app-1.2.0.tar.gz"} {
		if _, err := p.s.DB.ArtifactState(ctx, p.replica, "chef-proxy", path); err != nil {
			t.Fatal("the proxy did not cache", path, err)
		}
	}
	if code, _ := f.request(p.replicaAdmin, "PUT", market+"/cookbooks/app/9.0.0/app-9.0.0.tar.gz", f.app); code != "405" {
		t.Fatal("the proxy accepted a publication", code)
	}
	if code, _ := f.request(p.replicaReader, "GET", market+"/api/v1/cookbooks/app/versions/9_9_9/download", nil); code != "404" {
		t.Fatal("a version the universe does not list was served", code)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, "chef-proxy", "cookbooks/app/1.2.0/app-1.2.0.tar.gz", crypt.Digest(f.app), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if got, err := f.install(p.replicaReader, market); err == nil {
		t.Fatal("berks installed a denied proxied cookbook", got)
	}
	decide("allowed")
	if got, err := f.install(p.replicaReader, market); err != nil || got != chefMotd {
		t.Fatal("berks install after the denial was lifted", err, got)
	}
	// A proxy that keeps nothing fresh installs from revalidated metadata,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "chef-proxy", func(name string) {
		if got, err := f.install(p.replicaReader, p.base+"/chef/"+name); err != nil || got != chefMotd {
			t.Fatal("berks install through a never-fresh proxy", name, err, got)
		}
	})

	// Groups admit the proxy as a member next to a hosted repository. The
	// hosted member owns the cookbooks it holds, so its base replaces the
	// upstream's; the proxy answers only for cookbooks no hosted member owns,
	// under the group's namespace owners and review.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "chef-local", Format: store.ChefFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "chef-group", Format: store.ChefFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"chef-local", "chef-proxy"}}},
		store.Repository{Name: "chef-pinned", Format: store.ChefFormat, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{"chef-local", "chef-proxy"}, NamespaceOwners: map[string]string{"cookbooks/app/": "chef-local"}}},
		store.Repository{Name: "chef-reviewed", Format: store.ChefFormat, Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: []string{"chef-proxy"}}})
	localBase := puppetRelease(t, "base", map[string]string{"metadata.json": `{"name": "base", "version": "1.0.0", "dependencies": {}}`, "recipes/default.rb": "log 'local base'\n"})
	if code, _ := f.request(p.replicaAdmin, "PUT", p.base+"/chef/chef-local/cookbooks/base/1.0.0/base-1.0.0.tar.gz", localBase); code != "201" {
		t.Fatal("publish to the hosted member", code)
	}
	group := p.base + "/chef/chef-group"
	if got, err := f.install(p.replicaReader, group); err != nil || got != chefMotd {
		t.Fatal("berks install through a group with a proxy member", err, got)
	}
	vendored, err := os.ReadFile(filepath.Join(f.private, "consumer-"+strconv.Itoa(f.runs), "vendor", "base", "recipes", "default.rb"))
	if err != nil || !strings.Contains(string(vendored), "local base") {
		t.Fatal("the proxy member answered for a cookbook the hosted member owns", err, string(vendored))
	}
	var universe map[string]map[string]any
	if code, body := f.request(p.replicaReader, "GET", group+"/universe", nil); code != "200" || json.Unmarshal([]byte(body), &universe) != nil ||
		universe["app"]["1.2.0"] == nil || universe["base"]["1.0.0"] == nil {
		t.Fatal("the group's universe", code, body)
	}
	// A namespace owner confines a cookbook to its member, even one that does
	// not hold it; the group's review applies to its proxy member, whose base
	// is unassessed while app was allowed above.
	if code, body := f.request(p.replicaReader, "GET", p.base+"/chef/chef-pinned/universe", nil); code != "200" || strings.Contains(body, `"app"`) {
		t.Fatal("a pinned cookbook was listed from the proxy member", code, body)
	}
	if code, _ := f.request(p.replicaReader, "GET", p.base+"/chef/chef-pinned/api/v1/cookbooks/app/versions/1_2_0/download", nil); code != "404" {
		t.Fatal("a pinned cookbook came from the proxy member", code)
	}
	if code, _ := f.request(p.replicaReader, "GET", p.base+"/chef/chef-reviewed/api/v1/cookbooks/base/versions/1_0_0/download", nil); code != "403" {
		t.Fatal("a reviewed group served an unassessed proxied cookbook", code)
	}
	if code, _ := f.request(p.replicaReader, "GET", p.base+"/chef/chef-reviewed/api/v1/cookbooks/app/versions/1_2_0/download", nil); code != "200" {
		t.Fatal("a reviewed group refused an allowed proxied cookbook", code)
	}
}

// Stock Berkshelf installs public cookbooks from Chef's Supermarket
// (https://supermarket.chef.io) through a cratectl proxy. The Supermarket's
// universe names downloads with an explicit :443, and each download
// redirects to object storage with a query; the proxy follows it only to a
// configured download source. The cached archives are byte-identical to
// the Supermarket's, a proxy without that source refuses the archive, and a
// local denial stops a fresh install until it is lifted.
func TestChefProxyOfThePublicSupermarketWithStockBerkshelf(t *testing.T) {
	if publicJourney(t) {
		return
	}
	p, done := newReplicationPair(t, "chef-public-site")
	defer done()
	ctx := context.Background()
	// The public universe is about 8 MB; the harness's default store keeps
	// objects of at most 1 MiB.
	var err error
	if p.s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	berks, env := berksClient(t)
	public := []string{"0.0.0.0/0", "::/0"}
	const proxy = "supermarket-public"
	settings := func(sources ...upstream.Config) store.RepositorySettings {
		return store.RepositorySettings{Upstream: &upstream.Config{URL: "https://supermarket.chef.io/", Networks: public}, DownloadSources: sources,
			Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}
	}
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: proxy, Format: store.ChefFormat, Mode: "proxy", Access: "tenant",
			Settings: settings(upstream.Config{URL: "https://supermarket-production-cookbooks.s3.amazonaws.com/cookbook_versions/tarballs/", Networks: public, AllowSignedQuery: true})},
		store.Repository{Name: "supermarket-unsourced", Format: store.ChefFormat, Mode: "proxy", Access: "tenant", Settings: settings()})
	cookbooks := map[string]string{"ark": "6.0.33", "seven_zip": "5.0.0"}
	private := t.TempDir()
	runs := 0
	install := func() (string, error) {
		t.Helper()
		runs++
		dir := filepath.Join(private, "consumer-"+strconv.Itoa(runs))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		source := "http://token:#{ENV.fetch('CRATECTL_TOKEN')}@" + p.base[len("http://"):] + "/chef/" + proxy
		berksfile := "source \"" + source + "\"\ncookbook \"ark\", \"6.0.33\"\ncookbook \"seven_zip\", \"5.0.0\"\n"
		if err := os.WriteFile(filepath.Join(dir, "Berksfile"), []byte(berksfile), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		run := func(args ...string) error {
			cmd := exec.Command(berks, args...)
			cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
			cmd.Env = append([]string{"HOME=" + dir, "TMPDIR=" + private, "BERKSHELF_PATH=" + filepath.Join(dir, "berkshelf"), "CRATECTL_TOKEN=" + p.replicaReader,
				"NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}, env...)
			return cmd.Run()
		}
		vendor := filepath.Join(dir, "vendor")
		if err := run("install"); err != nil {
			return out.String(), err
		}
		if err := run("vendor", vendor); err != nil {
			return out.String(), err
		}
		for name, version := range cookbooks {
			var metadata struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			data, err := os.ReadFile(filepath.Join(vendor, name, "metadata.json"))
			if err == nil {
				err = json.Unmarshal(data, &metadata)
			}
			if err != nil || metadata.Name != name || metadata.Version != version {
				return out.String(), errors.New("vendored " + name + " is not " + version)
			}
		}
		return out.String(), nil
	}
	if out, err := install(); err != nil {
		t.Fatal("berks install of public cookbooks through the proxy", err, out)
	}
	// The Supermarket marks its universe max-age=0: later requests in the
	// install revalidated it with its ETag instead of refetching it.
	if lease, err := p.s.DB.Retrieval(ctx, p.replica, proxy, store.ChefUniversePath); err != nil || lease.ETag == "" || lease.LastStatus != http.StatusNotModified {
		t.Fatal("the proxy did not revalidate the public universe", lease.ETag, lease.LastStatus, err)
	}
	digests := map[string]string{}
	for name, version := range cookbooks {
		// The Supermarket's own download, redirects followed by the client.
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://supermarket.chef.io/api/v1/cookbooks/"+name+"/versions/"+version+"/download", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal("the Supermarket's download", name, err)
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("the Supermarket's download", name, response.StatusCode, err)
		}
		path := "cookbooks/" + name + "/" + version + "/" + name + "-" + version + ".tar.gz"
		cached, err := p.s.DB.ArtifactForPublication(ctx, p.replica, proxy, path)
		if err != nil || cached.Digest != crypt.Digest(data) {
			t.Fatal("the proxy's cached archive differs from the Supermarket's", path, err)
		}
		digests[name] = cached.Digest
	}
	// Without a download source the storage redirect is not followed.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/chef/supermarket-unsourced/api/v1/cookbooks/seven_zip/versions/5.0.0/download", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+p.replicaReader)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatal("a proxy followed a storage redirect to an unconfigured source", response.StatusCode)
	}
	decide := func(decision string) {
		t.Helper()
		if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, p.replica, proxy, "cookbooks/seven_zip/5.0.0/seven_zip-5.0.0.tar.gz", digests["seven_zip"], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	if out, err := install(); err == nil {
		t.Fatal("berks installed a denied public cookbook", out)
	}
	decide("allowed")
	if out, err := install(); err != nil {
		t.Fatal("berks install after the denial was lifted", err, out)
	}
}
