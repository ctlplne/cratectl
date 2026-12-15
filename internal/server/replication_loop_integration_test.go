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
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A chain of replicas records every hop an entry passed through, and a
// topology change that turns the chain into a cycle is refused as a loop
// before any entry of the looping page is applied: the replica keeps serving
// its last good copy and reports the loop. A push replica refuses a page that
// carries one of its own hops, and entries with too many hops are refused.
func TestReplicationRefusesLoopsAcrossAChainOfReplicas(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "loop-site")
	defer done()
	ctx := context.Background()
	const source, first, second, inbound = "ring", "ring-one", "ring-two", "ring-push"
	feed := func(name, credential string) upstream.Config {
		return upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: credential}
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: source, Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: first, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(source, "source-feed"), IntervalSeconds: 300, Deletion: "mirror"}}},
		store.Repository{Name: second, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(first, "replica-feed"), IntervalSeconds: 300, Deletion: "mirror"}}},
		store.Repository{Name: inbound, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
	files := map[string]string{"a/one.txt": "one\n", "b/two.txt": "two\n"}
	for path, body := range files {
		mavenPut(t, p.s, p.sourceOwner, source, path, body)
	}
	type run struct {
		Complete bool           `json:"complete"`
		Failure  string         `json:"failure"`
		Outcomes map[string]int `json:"outcomes"`
	}
	replicate := func(name string) run {
		t.Helper()
		w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+name+"/replication/run", "")
		var out run
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("run", name, w.Code, w.Body.String())
		}
		return out
	}
	if got := replicate(first); !got.Complete || got.Outcomes["copied"] != 2 {
		t.Fatal("first replica", got)
	}
	if got := replicate(second); !got.Complete || got.Outcomes["copied"] != 2 {
		t.Fatal("second replica", got)
	}

	// The second replica's feed names both hops its entries passed through.
	sourceID, firstID, secondID := p.s.replicationIdentity(p.source.Tenant, source), p.s.replicationIdentity(p.replica.Tenant, first), p.s.replicationIdentity(p.replica.Tenant, second)
	entries, _, err := p.s.DB.ReplicationEntries(ctx, p.replica, second, "", store.ReplicationPageLimit)
	if err != nil || len(entries) != 2 {
		t.Fatal("second replica entries", err, len(entries))
	}
	for _, e := range entries {
		if len(e.Origin) != 2 || e.Origin[0].Source != sourceID || e.Origin[1].Source != firstID || strings.Contains(string(mustJSON(t, e.Origin)), secondID) {
			t.Fatal("origin hops", e.Path, e.Origin)
		}
	}

	// Pointing the first replica at the second closes a cycle. Its next pass
	// is refused as a loop, applies nothing, and stock curl still reads its
	// copy.
	mavenPut(t, p.s, p.sourceOwner, source, "c/three.txt", "three\n")
	settings, _ := json.Marshal(store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(second, "replica-feed"), IntervalSeconds: 300, Deletion: "mirror"}})
	if err := p.s.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, first, settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before, _, err := p.s.DB.ReplicationEntries(ctx, p.replica, first, "", store.ReplicationPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	if got := replicate(first); got.Failure != "replication_loop" || got.Complete || len(got.Outcomes) != 0 {
		t.Fatal("cycle", got)
	}
	after, _, err := p.s.DB.ReplicationEntries(ctx, p.replica, first, "", store.ReplicationPageLimit)
	if err != nil || len(after) != len(before) || string(mustJSON(t, after)) != string(mustJSON(t, before)) {
		t.Fatal("a looping pass changed the replica", err)
	}
	private := t.TempDir()
	header := filepath.Join(private, "reader.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.replicaReader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for path, body := range files {
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, p.base+"/r/"+first+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil || out.String() != body {
			t.Fatal("curl from the looping replica", path, err, out.String())
		}
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodGet, "/api/v1/repositories/"+first+"/replication/status", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"last_error":"replication_loop"`) {
		t.Fatal("loop status", w.Code, w.Body.String())
	}

	// A push replica refuses a page carrying its own hop, applying nothing,
	// and a page whose entry has too many hops.
	ingest := func(body string) (int, string) {
		w := mavenHTTP(t, p.s, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+inbound+"/replication/ingest", body)
		return w.Code, w.Body.String()
	}
	code, raw := ingest(`{"begin":true}`)
	var begun struct {
		Token string `json:"token"`
	}
	if code != 200 || json.Unmarshal([]byte(raw), &begun) != nil {
		t.Fatal("begin", code, raw)
	}
	// The page is the chain's own two entries; the second carries the hops.
	page := func(origin []store.ReplicationHop) string {
		clean, looping := entries[0], entries[1]
		clean.Origin, looping.Origin = nil, origin
		body, _ := json.Marshal(map[string]any{"token": begun.Token, "after": "", "source": sourceID, "more": false, "entries": []store.ReplicationEntry{clean, looping}})
		return string(body)
	}
	inboundID := p.s.replicationIdentity(p.replica.Tenant, inbound)
	if code, raw := ingest(page([]store.ReplicationHop{{Feed: "push", Source: inboundID}})); code != 409 || !strings.Contains(raw, "replication_loop") {
		t.Fatal("push loop", code, raw)
	}
	if pending, _, err := p.s.DB.ReplicationEntries(ctx, p.replica, inbound, "", store.ReplicationPageLimit); err != nil || len(pending) != 0 {
		t.Fatal("a looping push page was applied", err, len(pending))
	}
	long := make([]store.ReplicationHop, store.ReplicationOriginHops)
	for n := range long {
		long[n] = store.ReplicationHop{Feed: "push", Source: strings.Repeat(string(rune('a'+n%26)), 64)}
	}
	if code, raw := ingest(page(long)); code < 400 || code >= 500 {
		t.Fatal("too many hops accepted", code, raw)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
