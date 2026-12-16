//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"testing"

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
