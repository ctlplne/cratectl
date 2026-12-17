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
// publication, and a denial in the proxy's tenant refuses the archive until
// it is lifted.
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
}

// Stock Berkshelf installs public cookbooks from Chef's Supermarket
// (https://supermarket.chef.io) through a cratectl proxy. The Supermarket's
// universe names downloads with an explicit :443, and each download
// redirects to object storage with a query; the proxy follows it only to a
// configured download source. The cached archives are byte-identical to
// the Supermarket's, a proxy without that source refuses the archive, and a
// local denial stops a fresh install until it is lifted.
func TestChefProxyOfThePublicSupermarketWithStockBerkshelf(t *testing.T) {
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
				"NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "CHEF_LICENSE=accept-silent"}, env...)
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
