//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// replicationPair is a source tenant and a replica tenant on one in-process
// server, for format replication journeys (ADR 0109).
type replicationPair struct {
	t                                        *testing.T
	s                                        *Server
	base                                     string
	source                                   store.Identity
	sourceOwner, replicaAdmin, replicaReader string
	replica                                  store.Identity
	ownerDSN                                 string
	// caFile holds the test server's CA in PEM when the pair serves HTTPS.
	caFile string
	// pushMode runs a journey with push replication: the source pushes its
	// feed to a push replica instead of the replica pulling it.
	pushMode bool
}

func newReplicationPair(t *testing.T, replicaTenant string) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairWith(t, replicaTenant, false)
}

// newReplicationPairWith serves HTTPS when secure is set: clients trust the
// test CA through caFile, and the replica trusts it as a private upstream CA.
func newReplicationPairWith(t *testing.T, replicaTenant string, secure bool) (*replicationPair, func()) {
	t.Helper()
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	p := &replicationPair{t: t, s: s, source: admin, sourceOwner: owner, ownerDSN: database.OwnerDSN}
	feedReader := provision(admin.Tenant, "replication-feed-reader", "reader")
	p.replicaAdmin = provision(replicaTenant, "operator", "admin")
	p.replicaReader = provision(replicaTenant, "replica-consumer", "reader")
	var err error
	if p.replica, err = s.DB.Authenticate(ctx, p.replicaAdmin); err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	p.base = scheme + listener.Addr().String()
	s.PublicURL = p.base
	s.UpstreamCredentials[replicaTenant+"/source-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/api/v1/repositories/"}
	// A proxy in the replica tenant may read the source tenant's hosted Hub.
	s.UpstreamCredentials[replicaTenant+"/source-hub"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/huggingface/"}
	// A Bazel proxy in the replica tenant may read the source's registries.
	s.UpstreamCredentials[replicaTenant+"/source-bazel"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/bazel/"}
	s.UpstreamCredentials[replicaTenant+"/source-forge"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/puppet/"}
	s.UpstreamCredentials[replicaTenant+"/source-pods"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/cocoapods/"}
	s.UpstreamCredentials[replicaTenant+"/source-rpm"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/rpm/"}
	s.UpstreamCredentials[replicaTenant+"/source-apt"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/apt/"}
	s.UpstreamCredentials[replicaTenant+"/source-apk"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/apk/"}
	s.UpstreamCredentials[replicaTenant+"/source-opkg"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/opkg/"}
	s.UpstreamCredentials[replicaTenant+"/source-hex"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/hex/"}
	s.UpstreamCredentials[replicaTenant+"/source-p2"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/p2/"}
	s.UpstreamCredentials[replicaTenant+"/source-bower"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/bower/"}
	s.UpstreamCredentials[replicaTenant+"/source-vagrant"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/vagrant/"}
	s.UpstreamCredentials[replicaTenant+"/source-nix"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/nix/"}
	s.UpstreamCredentials[replicaTenant+"/source-chef"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/chef/"}
	// A replica may read another replica of its own tenant.
	s.UpstreamCredentials[replicaTenant+"/replica-feed"] = UpstreamCredential{Value: p.replicaReader, AllowedURL: p.base + "/api/v1/repositories/"}
	// A source pushes to the replica tenant with its administrator.
	s.UpstreamCredentials[admin.Tenant+"/push-target"] = UpstreamCredential{Value: p.replicaAdmin, AllowedURL: p.base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	if !secure {
		server.Start()
		return p, server.Close
	}
	server.StartTLS()
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	p.caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p.caFile, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	if err := upstream.SetTrustRoots(bundle); err != nil {
		t.Fatal(err)
	}
	return p, func() { _ = upstream.SetTrustRoots(nil); server.Close() }
}

// repositories creates a hosted source repository and a replica of it with
// the same name in the replica tenant.
func (p *replicationPair) repositories(name, format string) {
	p.t.Helper()
	mavenRepositories(p.t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant"})
	mavenRepositories(p.t, p.s, p.replica, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
}

// pushRepositories creates a hosted source repository that pushes to a push
// replica with the same name in the replica tenant.
func (p *replicationPair) pushRepositories(name, format string) {
	p.t.Helper()
	mavenRepositories(p.t, p.s, p.replica, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
	mavenRepositories(p.t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
			Target: upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "push-target"}}}})
}

// push runs one complete push from the source and returns its outcomes.
func (p *replicationPair) push(name string) map[string]float64 {
	p.t.Helper()
	w := mavenHTTP(p.t, p.s, p.sourceOwner, "POST", "/api/v1/repositories/"+name+"/replication/push", "")
	var out struct {
		Complete bool               `json:"complete"`
		Failure  string             `json:"failure"`
		Outcomes map[string]float64 `json:"outcomes"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Complete || out.Failure != "" {
		p.t.Fatal("replication push", name, w.Code, w.Body.String())
	}
	return out.Outcomes
}

// replicaRepositories creates the source repository and its replica for
// the pair's replication mode.
func (p *replicationPair) replicaRepositories(name, format string) {
	p.t.Helper()
	if p.pushMode {
		p.pushRepositories(name, format)
		return
	}
	p.repositories(name, format)
}

// sync runs one complete pass in the pair's replication mode.
func (p *replicationPair) sync(name string) map[string]float64 {
	p.t.Helper()
	if p.pushMode {
		return p.push(name)
	}
	return p.replicate(name)
}

// replicate runs one complete pass and returns its outcome counts.
func (p *replicationPair) replicate(name string) map[string]float64 {
	p.t.Helper()
	w := mavenHTTP(p.t, p.s, p.replicaAdmin, "POST", "/api/v1/repositories/"+name+"/replication/run", "")
	var out struct {
		Complete bool               `json:"complete"`
		Failure  string             `json:"failure"`
		Outcomes map[string]float64 `json:"outcomes"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Complete || out.Failure != "" {
		p.t.Fatal("replication run", name, w.Code, w.Body.String())
	}
	return out.Outcomes
}

// deny records a denial at the source for one artifact.
func (p *replicationPair) deny(name, path, digest string) {
	p.t.Helper()
	ctx := context.Background()
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, name, path, digest, "denied")
		return err
	}); err != nil {
		p.t.Fatal(err)
	}
}

// artifacts lists a repository's paths and digests as the source sees them.
func (p *replicationPair) artifacts(name string) map[string]string {
	p.t.Helper()
	entries, _, err := p.s.DB.ReplicationEntries(context.Background(), p.source, name, "", store.ReplicationPageLimit)
	if err != nil {
		p.t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		out[e.Path] = e.Digest
	}
	return out
}
