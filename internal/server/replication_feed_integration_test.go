//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A source repository's replication feed lists every path in order, with the
// content identity of consumable entries and a withdrawal reason for denied,
// unreviewed and deleted ones, and serves exact bytes only for present
// entries. Unreplicable formats and modes, another tenant and local writes
// to a replica fail closed.
func TestReplicationFeedListsPolicyAndLifecycleAndRefusesReplicaWrites(t *testing.T) {
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, "feed-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	const source, review = "feed-source", "feed-review"
	mavenRepositories(t, s, admin,
		store.Repository{Name: source, Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: review, Format: "generic", Mode: "hosted", Access: "tenant", RequireReview: true},
		store.Repository{Name: "feed-nuget", Format: "nuget", Mode: "hosted", Access: "tenant"})
	files := map[string]string{"a/one.txt": "one", "b/two.txt": "two", "c/three.txt": "three", "d/four.txt": "four"}
	for p, body := range files {
		mavenPut(t, s, owner, source, p, body)
	}
	mavenPut(t, s, owner, review, "a/held.txt", "held")
	decide := func(repo, p, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, p, crypt.Digest([]byte(files[p])), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide(source, "b/two.txt", "denied")
	state, err := s.DB.ArtifactState(ctx, admin, source, "c/three.txt")
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, s, owner)
	if w := api("PUT", "/api/v1/repositories/"+source+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: "c/three.txt", Digest: crypt.Digest([]byte("three")),
		Action: "delete", ExpectedRevision: state.Revision, Reason: "Owned replication feed proof"}, "feed-delete"); w.Code != 200 {
		t.Fatal("delete", w.Code, w.Body.String())
	}

	type page struct {
		Entries []store.ReplicationEntry `json:"entries"`
		More    bool                     `json:"more"`
		Next    string                   `json:"next"`
	}
	read := func(token, repo, query string) (int, page) {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/api/v1/repositories/"+repo+"/replication/entries"+query, "")
		var p page
		if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &p) != nil {
			t.Fatal("feed page", w.Body.String())
		}
		return w.Code, p
	}
	code, first := read(reader, source, "?limit=2")
	if code != 200 || !first.More || first.Next != "b/two.txt" || len(first.Entries) != 2 {
		t.Fatal("first page", code, first)
	}
	one, two := first.Entries[0], first.Entries[1]
	if one.Path != "a/one.txt" || one.State != "present" || one.Digest != crypt.Digest([]byte("one")) || one.Size != 3 || len(one.Origin) != 0 {
		t.Fatal("present entry", one)
	}
	if two.Path != "b/two.txt" || two.State != "withdrawn" || two.Reason != "policy" || two.Digest != "" || two.Metadata != nil {
		t.Fatal("denied entry", two)
	}
	code, rest := read(reader, source, "?limit=2&after="+first.Next)
	if code != 200 || rest.More || len(rest.Entries) != 2 || rest.Entries[0].Path != "c/three.txt" || rest.Entries[0].State != "withdrawn" ||
		rest.Entries[0].Reason != "deleted" || rest.Entries[1].Path != "d/four.txt" || rest.Entries[1].State != "present" {
		t.Fatal("second page", code, rest)
	}
	if code, held := read(reader, review, ""); code != 200 || len(held.Entries) != 1 || held.Entries[0].State != "withdrawn" || held.Entries[0].Reason != "policy" {
		t.Fatal("unreviewed entry", code, held)
	}
	for _, query := range []string{"?limit=0", "?limit=501", "?cursor=x", "?after=../x", "?limit=1&limit=2"} {
		if code, _ := read(reader, source, query); code != 400 {
			t.Fatal("invalid page accepted", query, code)
		}
	}
	if code, _ := read(reader, "feed-nuget", ""); code != 409 {
		t.Fatal("unreplicable format", code)
	}

	content := func(token, p string) (int, string, string) {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/api/v1/repositories/"+source+"/replication/content?path="+p, "")
		return w.Code, w.Body.String(), w.Header().Get("X-Cratectl-Digest")
	}
	if code, body, digest := content(reader, "a/one.txt"); code != 200 || body != "one" || digest != crypt.Digest([]byte("one")) {
		t.Fatal("present content", code, body, digest)
	}
	if code, _, _ := content(reader, "b/two.txt"); code != 403 {
		t.Fatal("denied content", code)
	}
	if code, _, _ := content(reader, "c/three.txt"); code != 404 {
		t.Fatal("deleted content", code)
	}
	if code, _, _ := content(reader, "z/absent.txt"); code != 404 {
		t.Fatal("absent content", code)
	}

	// Replica configuration is validated, and a replica refuses local writes.
	feed := upstream.Config{URL: "https://source.invalid/api/v1/repositories/" + source + "/replication/", Networks: []string{"203.0.113.0/24"}}
	valid := store.ReplicationSettings{Source: feed, IntervalSeconds: 300, Deletion: "mirror"}
	for name, repo := range map[string]store.Repository{
		"proxy":    {Name: "replica-proxy", Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &feed, Replication: &valid}},
		"nuget":    {Name: "replica-nuget", Format: "nuget", Mode: "hosted", Settings: store.RepositorySettings{Replication: &valid}},
		"cran":     {Name: "replica-cran", Format: "cran", Mode: "hosted", Settings: store.RepositorySettings{Replication: &valid}},
		"interval": {Name: "replica-fast", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed, IntervalSeconds: 5, Deletion: "mirror"}}},
		"deletion": {Name: "replica-del", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed, IntervalSeconds: 300, Deletion: "purge"}}},
		"feed":     {Name: "replica-url", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: upstream.Config{URL: "https://source.invalid/r/x/", Networks: feed.Networks}, IntervalSeconds: 300, Deletion: "mirror"}}},
		"rate":     {Name: "replica-rate", Format: "generic", Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed, IntervalSeconds: 300, BytesPerSecond: 10, Deletion: "retain"}}},
	} {
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, admin, repo) }); err == nil {
			t.Fatal("accepted invalid replica", name)
		}
	}
	mavenRepositories(t, s, admin, store.Repository{Name: "feed-replica", Format: "maven", Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{Replication: &valid}})
	if w := mavenHTTP(t, s, owner, "PUT", "/r/feed-replica/org/example/x/1.0/x-1.0.pom", "pom"); w.Code != 405 || !strings.Contains(w.Body.String(), "read_only_replica") {
		t.Fatal("local write to a replica", w.Code, w.Body.String())
	}

	// Another tenant's repository of the same name is its own.
	other, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "feed-other", "operator", "admin", other, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if code, _ := read(other, source, ""); code != 404 {
		t.Fatal("another tenant read the feed", code)
	}
}
