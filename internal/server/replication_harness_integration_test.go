//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// replicationPair is a source tenant and a replica tenant, for format
// replication journeys (ADR 0109). By default both are on one in-process
// server; across installations the replica tenant has a second server with
// its own database, object store and address.
type replicationPair struct {
	t    *testing.T
	s    *Server
	base string
	// rs and rbase are the replica tenant's server and address: the
	// source's own on one installation.
	rs                                       *Server
	rbase                                    string
	source                                   store.Identity
	sourceOwner, replicaAdmin, replicaReader string
	replica                                  store.Identity
	ownerDSN                                 string
	// replicaDSN owns the replica tenant's database.
	replicaDSN string
	// Stop only the replica listener when replacing it with a client-authenticating gateway.
	stopReplica func()
	// caFile holds the test server's CA in PEM when the pair serves HTTPS.
	caFile string
	// pushMode runs a journey with push replication: the source pushes its
	// feed to a push replica instead of the replica pulling it.
	pushMode bool
	// intercept, when set, sees each request to the source address first and
	// reports whether it answered, as a relay or a failing remote would.
	intercept atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]
}

func newReplicationPair(t *testing.T, replicaTenant string) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairWith(t, replicaTenant, false)
}

// newReplicationPairWith serves HTTPS when secure is set: clients trust the
// test CA through caFile, and the replica trusts it as a private upstream CA.
func newReplicationPairWith(t *testing.T, replicaTenant string, secure bool) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairOn(t, replicaTenant, secure, false)
}

// Keep clients on IPv4, including clients reaching the replica from
// containers. In a two-installation run the source has another loopback
// address at the same project-owned port. Never fall back to another port.
// Linux answers on all of 127.0.0.0/8, so a source without TLS is 127.0.0.2
// there: SwiftPM and OpenTofu do not accept an IPv6 address as a registry's
// host. The test certificate names 127.0.0.1 and ::1 only, and macOS has no
// other loopback address, so there the source is ::1. Dart sends a token over
// plain HTTP to ::1 and 127.0.0.1 only, so its journey asks for ::1 as well.
func replicationListeners(t *testing.T, installations, ipv6 bool) (net.Listener, net.Listener) {
	t.Helper()
	owned, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owned.Close() })
	if !installations {
		return owned, nil
	}
	network, address := "tcp6", "[::1]:38443"
	if runtime.GOOS == "linux" && !ipv6 {
		network, address = "tcp4", "127.0.0.2:38443"
	}
	source, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	return source, owned
}

// listenerNetwork is the one address a listener has, as an upstream network.
func listenerNetwork(l net.Listener) string {
	ip := l.Addr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()).String()
}

// hosts are the names of both installations' addresses, without the port.
func (p *replicationPair) hosts() []string {
	p.t.Helper()
	var out []string
	for _, base := range []string{p.base, p.rbase} {
		u, err := url.Parse(base)
		if err != nil {
			p.t.Fatal(err)
		}
		if !slices.Contains(out, u.Hostname()) {
			out = append(out, u.Hostname())
		}
	}
	return out
}

// netrc is a .netrc file with one credential for both installations.
func (p *replicationPair) netrc(login, token string) string {
	out := ""
	for _, host := range p.hosts() {
		out += "machine " + host + " login " + login + " password " + token + "\n"
	}
	return out
}

// newReplicationPairOn puts the replica tenant on a second installation
// when installations is set: its own server, database, object store and
// address, reaching the source only over the network with the source's
// credentials.
func newReplicationPairOn(t *testing.T, replicaTenant string, secure, installations bool) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairTLS(t, replicaTenant, secure, installations, false, secure)
}

// newReplicationPairIPv6 is newReplicationPairOn over plain HTTP with the
// source of two installations on ::1 on every host.
func newReplicationPairIPv6(t *testing.T, replicaTenant string, installations bool) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairTLS(t, replicaTenant, false, installations, false, true)
}

// newReplicationPairWithIdentity serves HTTPS with a certificate for
// 127.0.0.1 issued by a local CA (crypt.LocalIdentity) instead of the
// httptest certificate, which is its own issuer: Erlang's TLS refuses such a
// self-signed leaf even when it is trusted.
func newReplicationPairWithIdentity(t *testing.T, replicaTenant string) (*replicationPair, func()) {
	t.Helper()
	return newReplicationPairTLS(t, replicaTenant, true, false, true, true)
}

func newReplicationPairTLS(t *testing.T, replicaTenant string, secure, installations, identity, ipv6 bool) (*replicationPair, func()) {
	t.Helper()
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(dsn, tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, dsn, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	p := &replicationPair{t: t, s: s, rs: s, source: admin, sourceOwner: owner, ownerDSN: database.OwnerDSN, replicaDSN: database.OwnerDSN}
	replicaDSN := database.OwnerDSN
	if installations {
		rs, replicaDatabase, _, _ := schemaServer(t)
		p.rs, replicaDSN = rs, replicaDatabase.OwnerDSN
		p.replicaDSN = replicaDSN
	}
	feedReader := provision(database.OwnerDSN, admin.Tenant, "replication-feed-reader", "reader")
	p.replicaAdmin = provision(replicaDSN, replicaTenant, "operator", "admin")
	p.replicaReader = provision(replicaDSN, replicaTenant, "replica-consumer", "reader")
	var err error
	if p.replica, err = p.rs.DB.Authenticate(ctx, p.replicaAdmin); err != nil {
		t.Fatal(err)
	}
	listener, replicaListener := replicationListeners(t, installations, ipv6)
	if installations {
		p.rs.PrivateUpstreamNetworks = []string{listenerNetwork(listener)}
	}
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	p.base = scheme + listener.Addr().String()
	s.PublicURL = p.base
	p.rbase = p.base
	if installations {
		p.rbase = scheme + replicaListener.Addr().String()
		p.rs.PublicURL = p.rbase
	}
	p.rs.UpstreamCredentials[replicaTenant+"/source-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/api/v1/repositories/"}
	// A proxy in the replica tenant may read the source tenant's hosted Hub.
	p.rs.UpstreamCredentials[replicaTenant+"/source-hub"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/huggingface/"}
	// A Bazel proxy in the replica tenant may read the source's registries.
	p.rs.UpstreamCredentials[replicaTenant+"/source-bazel"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/bazel/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-forge"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/puppet/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-pods"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/cocoapods/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-rpm"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/rpm/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-apt"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/apt/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-apk"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/apk/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-opkg"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/opkg/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-hex"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/hex/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-p2"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/p2/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-bower"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/bower/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-vagrant"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/vagrant/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-nix"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/nix/"}
	p.rs.UpstreamCredentials[replicaTenant+"/source-chef"] = UpstreamCredential{Value: feedReader, AllowedURL: p.base + "/chef/"}
	// A replica may read another replica of its own tenant.
	p.rs.UpstreamCredentials[replicaTenant+"/replica-feed"] = UpstreamCredential{Value: p.replicaReader, AllowedURL: p.rbase + "/api/v1/repositories/"}
	// A source pushes to the replica tenant with its administrator.
	s.UpstreamCredentials[admin.Tenant+"/push-target"] = UpstreamCredential{Value: p.replicaAdmin, AllowedURL: p.rbase + "/api/v1/repositories/"}
	servers := []*httptest.Server{{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if intercept := p.intercept.Load(); intercept != nil && (*intercept)(w, r) {
			return
		}
		s.ServeHTTP(w, r)
	})}}}
	if installations {
		servers = append(servers, &httptest.Server{Listener: replicaListener, Config: &http.Server{Handler: p.rs}})
		p.stopReplica = servers[1].Close
	}
	closeAll := func() {
		for _, server := range servers {
			server.Close()
		}
	}
	if !secure {
		for _, server := range servers {
			server.Start()
		}
		return p, closeAll
	}
	// Every httptest server presents the same test certificate, so one
	// trusted bundle serves both installations.
	var bundle []byte
	if identity {
		local, err := crypt.LocalIdentity("127.0.0.1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		config, err := crypt.ServerTLS(local)
		if err != nil {
			t.Fatal(err)
		}
		for _, server := range servers {
			server.TLS = config
		}
		bundle = []byte(local.CA)
	}
	for _, server := range servers {
		server.StartTLS()
	}
	if bundle == nil {
		bundle = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: servers[0].Certificate().Raw})
	}
	p.caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p.caFile, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	if err := upstream.SetTrustRoots(bundle); err != nil {
		t.Fatal(err)
	}
	return p, func() { _ = upstream.SetTrustRoots(nil); closeAll() }
}

// repositories creates a hosted source repository and a replica of it with
// the same name in the replica tenant.
func (p *replicationPair) repositories(name, format string) {
	p.t.Helper()
	mavenRepositories(p.t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant"})
	mavenRepositories(p.t, p.rs, p.replica, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}}})
}

// pushRepositories creates a hosted source repository that pushes to a push
// replica with the same name in the replica tenant.
func (p *replicationPair) pushRepositories(name, format string) {
	p.t.Helper()
	mavenRepositories(p.t, p.rs, p.replica, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
	mavenRepositories(p.t, p.s, p.source, store.Repository{Name: name, Format: format, Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
			Target: upstream.Config{URL: p.rbase + "/api/v1/repositories/" + name + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "push-target"}}}})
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
	w := mavenHTTP(p.t, p.rs, p.replicaAdmin, "POST", "/api/v1/repositories/"+name+"/replication/run", "")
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

// feedPages reads a source's whole replication feed through its HTTP API,
// limit entries a page, following each page's next path.
func (p *replicationPair) feedPages(name string, limit int) []store.ReplicationEntry {
	p.t.Helper()
	var all []store.ReplicationEntry
	after := ""
	for range 10000 {
		path := "/api/v1/repositories/" + name + "/replication/entries?limit=" + strconv.Itoa(limit)
		if after != "" {
			path += "&after=" + url.QueryEscape(after)
		}
		w := mavenHTTP(p.t, p.s, p.sourceOwner, "GET", path, "")
		var page struct {
			Entries []store.ReplicationEntry `json:"entries"`
			More    bool                     `json:"more"`
			Next    string                   `json:"next"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Entries) > limit {
			p.t.Fatal("replication feed page", name, w.Code, w.Body.String())
		}
		all = append(all, page.Entries...)
		if !page.More {
			return all
		}
		if page.Next <= after {
			p.t.Fatal("a replication feed page did not advance", name, after, page.Next)
		}
		after = page.Next
	}
	p.t.Fatal("the replication feed did not end", name)
	return nil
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
