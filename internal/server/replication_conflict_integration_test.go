//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Two sites publish the same path with different bytes. A replica re-homed
// from one to the other records a conflict and keeps serving its copy; it is
// never overwritten silently. An administrator keeps the copy, which stops
// the conflict being reported, reopens it, and adopts the source's bytes,
// which the next pass fetches, verifies and serves. Stale or unauthorized
// decisions are refused. A push replica that two sources push the same path
// to resolves the same way through its ingest API.
func TestReplicationConflictsNeedAnAdministratorsDecision(t *testing.T) {
	replicationConflictsJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsConflictsNeedAnAdministratorsDecision(t *testing.T) {
	replicationConflictsJourney(t, true)
}

func replicationConflictsJourney(t *testing.T, installations bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "conflict-site", false, installations)
	defer done()
	ctx := context.Background()
	const siteA, siteB, replica = "site-a", "site-b", "federated"
	feed := func(name string) upstream.Config {
		return upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: siteA, Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: siteB, Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: replica, Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(siteA), IntervalSeconds: 300, Deletion: "retain"}}})
	const path = "release/app.txt"
	bodyA, bodyB := "built at site A\n", "built at site B\n"
	mavenPut(t, p.s, p.sourceOwner, siteA, path, bodyA)
	mavenPut(t, p.s, p.sourceOwner, siteB, path, bodyB)
	digestA, digestB := crypt.Digest([]byte(bodyA)), crypt.Digest([]byte(bodyB))
	private := t.TempDir()
	header := filepath.Join(private, "reader.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.replicaReader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	read := func(repo string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, p.rbase+"/r/"+repo+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", repo, err)
		}
		return out.String()
	}
	type outcome struct {
		Complete bool           `json:"complete"`
		Failure  string         `json:"failure"`
		Outcomes map[string]int `json:"outcomes"`
	}
	replicate := func() map[string]int {
		t.Helper()
		w := mavenHTTP(t, p.rs, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+replica+"/replication/run", "")
		var out outcome
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Complete {
			t.Fatal("run", w.Code, w.Body.String())
		}
		return out.Outcomes
	}
	type state struct {
		Status    store.ReplicationStatus     `json:"status"`
		Conflicts []store.ReplicationConflict `json:"conflicts"`
	}
	status := func(repo string) state {
		t.Helper()
		w := mavenHTTP(t, p.rs, p.replicaAdmin, http.MethodGet, "/api/v1/repositories/"+repo+"/replication/status", "")
		var out state
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("status", w.Code, w.Body.String())
		}
		return out
	}
	resolve := func(token, repo, resolution, local, source string) int {
		body, _ := json.Marshal(store.ReplicationConflictResolution{Path: path, LocalDigest: local, SourceDigest: source, Resolution: resolution, Reason: "Federation review " + resolution})
		return mavenHTTP(t, p.rs, token, http.MethodPut, "/api/v1/repositories/"+repo+"/replication/conflicts", string(body)).Code
	}
	if got := replicate(); got["copied"] != 1 {
		t.Fatal("first pass", got)
	}

	// Re-home the replica to site B, as a restored or migrated configuration
	// would: the path holds other bytes there.
	settings, _ := json.Marshal(store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(siteB), IntervalSeconds: 300, Deletion: "retain"}})
	if err := p.rs.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, replica, settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := replicate(); got["conflict"] != 1 {
		t.Fatal("conflict pass", got)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("the replica's copy changed without a decision", got)
	}
	st := status(replica)
	if st.Status.Conflicts != 1 || len(st.Conflicts) != 1 || st.Conflicts[0].LocalDigest != digestA || st.Conflicts[0].SourceDigest != digestB || st.Conflicts[0].Resolution != "" {
		t.Fatal("open conflict", st)
	}

	// Decisions must name the recorded digests and come from an administrator.
	if code := resolve(p.replicaAdmin, replica, "adopt", digestB, digestA); code != 409 {
		t.Fatal("stale decision", code)
	}
	if code := resolve(p.replicaReader, replica, "adopt", digestA, digestB); code != 403 {
		t.Fatal("reader decision", code)
	}
	if code := resolve(p.replicaAdmin, replica, "overwrite", digestA, digestB); code != 409 {
		t.Fatal("unknown resolution", code)
	}

	// Keeping the copy stops the conflict being reported.
	if code := resolve(p.replicaAdmin, replica, "keep", digestA, digestB); code != 200 {
		t.Fatal("keep", code)
	}
	st = status(replica)
	if st.Status.Conflicts != 0 || len(st.Conflicts) != 1 || st.Conflicts[0].Resolution != "keep" || st.Conflicts[0].ResolvedBy != "operator" || st.Conflicts[0].ResolvedAt == nil {
		t.Fatal("kept conflict", st)
	}
	if got := replicate(); got["kept"] != 1 || got["conflict"] != 0 {
		t.Fatal("pass after keep", got)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("a kept copy changed", got)
	}
	// Reopening reports it again.
	if code := resolve(p.replicaAdmin, replica, "", digestA, digestB); code != 200 {
		t.Fatal("reopen", code)
	}
	if st := status(replica); st.Status.Conflicts != 1 || st.Conflicts[0].Resolution != "" || st.Conflicts[0].ResolvedAt != nil {
		t.Fatal("reopened conflict", st)
	}
	if got := replicate(); got["conflict"] != 1 {
		t.Fatal("pass after reopening", got)
	}

	// Adopting makes the next pass fetch and serve the source's bytes.
	if code := resolve(p.replicaAdmin, replica, "adopt", digestA, digestB); code != 200 {
		t.Fatal("adopt", code)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("a decision changed bytes before a pass", got)
	}
	if got := replicate(); got["adopted"] != 1 {
		t.Fatal("adopting pass", got)
	}
	if got := read(replica); got != bodyB {
		t.Fatal("adopted bytes", got)
	}
	if st := status(replica); st.Status.Conflicts != 0 || len(st.Conflicts) != 0 {
		t.Fatal("conflict after adoption", st)
	}
	if got := replicate(); got["unchanged"] != 1 || got["conflict"] != 0 {
		t.Fatal("pass after adoption", got)
	}

	// Two sources push the same path to one push replica.
	const inbound = "federated-push"
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: inbound, Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "retain"}}})
	target := upstream.Config{URL: p.rbase + "/api/v1/repositories/" + inbound + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "push-target"}
	for name, body := range map[string]string{"push-a": bodyA, "push-b": bodyB} {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{Target: target, IntervalSeconds: 300}}})
		mavenPut(t, p.s, p.sourceOwner, name, path, body)
	}
	if got := p.push("push-a"); got["copied"] != 1 {
		t.Fatal("push from site A", got)
	}
	if got := p.push("push-b"); got["conflict"] != 1 {
		t.Fatal("conflicting push from site B", got)
	}
	if got := read(inbound); got != bodyA {
		t.Fatal("a push overwrote the replica without a decision", got)
	}
	if code := resolve(p.replicaAdmin, inbound, "adopt", digestA, digestB); code != 200 {
		t.Fatal("adopt pushed bytes", code)
	}
	if got := p.push("push-b"); got["adopted"] != 1 || got["copied"] != 0 {
		t.Fatal("adopting push", got)
	}
	if got := read(inbound); got != bodyB {
		t.Fatal("adopted pushed bytes", got)
	}
}
