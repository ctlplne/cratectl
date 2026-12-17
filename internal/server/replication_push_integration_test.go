//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A source repository pushes its feed to a push replica in another tenant:
// stock curl reads every file from the replica with the source's exact
// bytes, a second push sends no bytes, and a source denial is pushed as a
// withdrawal. The replica's ingest API verifies uploaded bytes against the
// submitted digest, keeps its cursor until every needed path is held,
// refuses out-of-order pages, non-administrators and pull runs, and a pull
// replica refuses pushes.
func TestReplicationPushesGenericRepositoriesToAPushReplica(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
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
	targetAdmin := provision("push-site", "operator", "admin")
	targetReader := provision("push-site", "push-reader", "reader")
	targetWriter := provision("push-site", "push-writer", "writer")
	targetIdentity, err := s.DB.Authenticate(ctx, targetAdmin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	s.UpstreamCredentials[admin.Tenant+"/push-target"] = UpstreamCredential{Value: targetAdmin, AllowedURL: base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	target := func(name string) upstream.Config {
		return upstream.Config{URL: base + "/api/v1/repositories/" + name + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "push-target"}
	}
	mavenRepositories(t, s, targetIdentity,
		store.Repository{Name: "inbound", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}},
		store.Repository{Name: "pulled", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
				Source: upstream.Config{URL: base + "/api/v1/repositories/outbound/replication/", Networks: s.PrivateUpstreamNetworks}}}})
	mavenRepositories(t, s, admin,
		store.Repository{Name: "outbound", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{Target: target("inbound"), IntervalSeconds: 300}}},
		store.Repository{Name: "misdirected", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{Target: target("pulled"), IntervalSeconds: 300}}})
	for name, repo := range map[string]store.Repository{
		"push with source": {Name: "bad-push", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror", Source: target("x")}}},
		"replica pushing":  {Name: "bad-both", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}, ReplicationPush: &store.ReplicationPush{Target: target("inbound"), IntervalSeconds: 300}}},
		// Every implemented format is replicable; an unimplemented one is not.
		"unreplicable push": {Name: "bad-jetbrains", Format: "jetbrains", Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{Target: target("inbound"), IntervalSeconds: 300}}},
		"unknown mode":      {Name: "bad-mode", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "sync", IntervalSeconds: 300, Deletion: "mirror", Source: target("x")}}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, repo) }); err == nil {
			t.Fatal("accepted", name)
		}
	}
	files := map[string]string{"a/one.txt": strings.Repeat("one\n", 3000), "b/two.txt": strings.Repeat("two\n", 4000), "c/three.txt": strings.Repeat("three\n", 500)}
	for p, body := range files {
		mavenPut(t, s, owner, "outbound", p, body)
	}
	type result struct {
		Complete bool           `json:"complete"`
		Failure  string         `json:"failure"`
		Outcomes map[string]int `json:"outcomes"`
		Bytes    int64          `json:"bytes"`
	}
	push := func(repo string) result {
		t.Helper()
		w := mavenHTTP(t, s, owner, "POST", "/api/v1/repositories/"+repo+"/replication/push", "")
		var out result
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("push", repo, w.Code, w.Body.String())
		}
		return out
	}
	read := func(path string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--user", "token:"+targetReader, base+"/r/inbound/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		body := out.String()
		n := strings.LastIndexByte(body, '\n')
		code := 0
		_ = json.Unmarshal([]byte(body[n+1:]), &code)
		return code, body[:n]
	}
	if first := push("outbound"); !first.Complete || first.Failure != "" || first.Outcomes["copied"] != 3 || first.Bytes == 0 {
		t.Fatal("first push", first)
	}
	for p, body := range files {
		if code, got := read(p); code != 200 || got != body {
			t.Fatal("push replica bytes", p, code, len(got))
		}
	}
	if again := push("outbound"); !again.Complete || again.Outcomes["copied"] != 0 || again.Outcomes["unchanged"] != 3 || again.Bytes != 0 {
		t.Fatal("second push", again)
	}

	// A source denial is pushed as a withdrawal.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, "outbound", "b/two.txt", crypt.Digest([]byte(files["b/two.txt"])), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if denied := push("outbound"); denied.Outcomes["withdrawn"] != 1 {
		t.Fatal("denial push", denied)
	}
	if code, _ := read("b/two.txt"); code == 200 {
		t.Fatal("push replica serves a path withdrawn at the source")
	}

	// A pull replica refuses pushes; a push replica refuses pull runs.
	if refused := push("misdirected"); refused.Failure != "target_conflict" || refused.Complete {
		t.Fatal("push to a pull replica", refused)
	}
	w := mavenHTTP(t, s, targetAdmin, "POST", "/api/v1/repositories/inbound/replication/run", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "replica_receives_pushes") {
		t.Fatal("pull run on a push replica", w.Code, w.Body.String())
	}

	// The ingest API, called directly.
	ingest := func(token string, in replicationIngestRequest) (*httptest.ResponseRecorder, replicationIngestResponse) {
		t.Helper()
		raw, _ := json.Marshal(in)
		w := mavenHTTP(t, s, token, "POST", "/api/v1/repositories/inbound/replication/ingest", string(raw))
		var out replicationIngestResponse
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w, out
	}
	if w, _ := ingest(targetWriter, replicationIngestRequest{Begin: true}); w.Code != 403 {
		t.Fatal("a writer began a push", w.Code)
	}
	w, begun := ingest(targetAdmin, replicationIngestRequest{Begin: true})
	if w.Code != 200 || begun.Token == "" || begun.Cursor != "" {
		t.Fatal("begin", w.Code, w.Body.String())
	}
	if w, _ := ingest(targetAdmin, replicationIngestRequest{Begin: true}); w.Code != 409 || !strings.Contains(w.Body.String(), "replication_running") {
		t.Fatal("a second push began while one held the replica", w.Code)
	}
	fresh := "fresh bytes for the push replica"
	entry := store.ReplicationEntry{Path: "d/four.txt", State: "present", Digest: crypt.Digest([]byte(fresh)), Size: int64(len(fresh)), MediaType: "text/plain", Metadata: []byte(`{}`)}
	source := strings.Repeat("ab", 32)
	if w, _ := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, After: "z", Source: source, Entries: []store.ReplicationEntry{entry}}); w.Code != 409 ||
		!strings.Contains(w.Body.String(), "replication_cursor_mismatch") {
		t.Fatal("page after another cursor", w.Code, w.Body.String())
	}
	w, page := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, Source: source, Entries: []store.ReplicationEntry{entry}, More: true})
	if w.Code != 200 || len(page.Need) != 1 || page.Need[0] != "d/four.txt" {
		t.Fatal("page", w.Code, w.Body.String())
	}
	if w, _ := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, Advance: true}); w.Code != 409 || !strings.Contains(w.Body.String(), "replication_content_missing") {
		t.Fatal("advance before content", w.Code, w.Body.String())
	}
	upload := func(body string) *httptest.ResponseRecorder {
		return nugetHTTP(t, s, targetAdmin, "PUT", "/api/v1/repositories/inbound/replication/ingest/content?token="+begun.Token+"&path=d/four.txt", []byte(body), "application/octet-stream")
	}
	if w := upload(strings.ToUpper(fresh)); w.Code != 422 {
		t.Fatal("forged content", w.Code, w.Body.String())
	}
	if code, _ := read("d/four.txt"); code == 200 {
		t.Fatal("forged content committed")
	}
	if w := upload(fresh); w.Code != 200 || !strings.Contains(w.Body.String(), "copied") {
		t.Fatal("content", w.Code, w.Body.String())
	}
	if w, advanced := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, Advance: true}); w.Code != 200 || advanced.Cursor != "d/four.txt" || advanced.Complete {
		t.Fatal("advance", w.Code, w.Body.String())
	}
	if w, _ := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, End: true}); w.Code != 200 {
		t.Fatal("end", w.Code, w.Body.String())
	}
	if code, got := read("d/four.txt"); code != 200 || got != fresh {
		t.Fatal("ingested content", code, got)
	}
	if w, _ := ingest(targetAdmin, replicationIngestRequest{Token: begun.Token, Advance: true}); w.Code != 409 || !strings.Contains(w.Body.String(), "replication_lease_lost") {
		t.Fatal("advance after end", w.Code, w.Body.String())
	}
}
