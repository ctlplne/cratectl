//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
}

func newReplicationPair(t *testing.T, replicaTenant string) (*replicationPair, func()) {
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
	p.base = "http://" + listener.Addr().String()
	s.PublicURL = p.base
	s.UpstreamCredentials[replicaTenant+"/source-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	return p, server.Close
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
