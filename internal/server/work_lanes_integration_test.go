//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

// A migration publishes faster than its content can be verified, so a long
// backlog of checks builds up, and it goes on publishing. Beside it the index
// of activity, a security analysis, an inventory of storage, a reconciliation,
// a webhook and ordinary clients all get on with one worker slot for each kind
// of work. None waits for the backlog.
func TestKindsOfWorkDoNotWaitForEachOther(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	migrator, client := grantActor(t, d.OwnerDSN, admin.Tenant, "migrator", "writer"), grantActor(t, d.OwnerDSN, admin.Tenant, "client", "writer")
	mavenRepositories(t, s, admin, store.Repository{Name: "migrated", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "daily", Format: "generic", Mode: "hosted", Access: "tenant"})
	send := func(want int, token, method, path, body string) string {
		t.Helper()
		w := mavenHTTP(t, s, token, method, "/api/v1/"+path, body, "Idempotency-Key", fmt.Sprintf("lanes-%d", time.Now().UnixNano()))
		if w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	block := strings.Repeat("0123456789abcdef", 8<<10)
	const backlog = 60
	for n := range backlog {
		mavenPut(t, s, migrator, "migrated", fmt.Sprintf("old/%d.bin", n), fmt.Sprintf("%d %s", n, block))
	}
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	var hooks atomic.Int64
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		hooks.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	send(200, token, "PUT", "notifications/endpoints/daily", `{"upstream":{"url":"`+hook.URL+`/hook","networks":["127.0.0.1/32"]},"events":["*.published"],"repositories":["daily"]}`)

	identity, err := s.DB.AuthenticateWorker(t.Context(), grantActor(t, d.OwnerDSN, admin.Tenant, "lane-worker", "worker"))
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		// 128 KiB at 64 KiB a second: each check of migrated content takes two
		// seconds, and the backlog two minutes.
		stopped <- worker.Run(run, s.DB, s.Blobs, worker.Options{Name: "lane-worker", Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
			Lease: 30 * time.Second, Poll: 50 * time.Millisecond, Timeout: time.Minute, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, BytesPerSecond: 64 << 10, Deliver: s.DeliverNotification})
	}()
	defer func() { stop(); <-stopped }()

	// The migration goes on.
	var migration sync.WaitGroup
	var moved atomic.Int64
	end := make(chan struct{})
	for lane := range 4 {
		migration.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-end:
					return
				case <-time.After(20 * time.Millisecond):
				}
				r := httptest.NewRequest("PUT", fmt.Sprintf("/r/migrated/new/%d-%d.bin", lane, n), strings.NewReader(fmt.Sprintf("%d %d %s", lane, n, block)))
				r.Header.Set("Authorization", "Bearer "+migrator)
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				if w.Code != 201 {
					t.Error("migration", w.Code, w.Body.String())
					return
				}
				moved.Add(1)
			}
		})
	}
	defer func() {
		migration.Wait()
	}()
	defer close(end)

	const soon = 45 * time.Second
	jobs := func(condition string) (n int) {
		t.Helper()
		if err := s.DB.Tx(t.Context(), admin, false, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.jobs WHERE state NOT IN ('succeeded') AND `+condition).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	id := func(answer string) string {
		t.Helper()
		var admitted struct{ Job string }
		if json.Unmarshal([]byte(answer), &admitted) != nil || admitted.Job == "" {
			t.Fatal("no job", answer)
		}
		return admitted.Job
	}
	// Long work is done in steps. It gets on when several of them are done.
	getsOn := func(what, job string, steps int) {
		t.Helper()
		begun := time.Now()
		eventually(t, what, soon, func() bool {
			var detail struct {
				State      string
				Generation int
			}
			if err := json.Unmarshal([]byte(send(200, token, "GET", "jobs/"+job, "")), &detail); err != nil {
				t.Fatal(err)
			}
			return detail.State == "succeeded" || detail.Generation >= steps
		})
		t.Log(what, "after", time.Since(begun).Round(time.Millisecond), "beside", jobs(`kind='artifact.integrity'`), "waiting checks")
	}

	// Clients.
	slowest := time.Duration(0)
	for n := range 20 {
		begun := time.Now()
		mavenPut(t, s, client, "daily", fmt.Sprintf("tool-%d.txt", n), fmt.Sprint("tool ", n))
		if w := mavenHTTP(t, s, client, "GET", fmt.Sprintf("/r/daily/tool-%d.txt", n), ""); w.Code != 200 || w.Body.String() != fmt.Sprint("tool ", n) {
			t.Fatal("a client's file", w.Code)
		}
		slowest = max(slowest, time.Since(begun))
	}
	t.Log("the slowest of 20 publications and downloads took", slowest.Round(time.Millisecond))
	if slowest > 10*time.Second {
		t.Error("clients waited for the migration")
	}
	eventually(t, "the webhook's messages", soon, func() bool { return hooks.Load() == 20 })
	// The index of activity has the clients' publications.
	eventually(t, "the index of activity", soon, func() bool {
		return jobs(`kind='artifact.published' AND queue='events' AND sequence<=(SELECT max(sequence) FROM cratectl.events WHERE payload::jsonb->>'actor'='client')`) == 0
	})
	// Storage and maintenance.
	getsOn("an inventory of storage", id(send(202, token, "POST", "maintenance/storage-inventories", `{}`)), 4)
	getsOn("a reconciliation of leases", id(send(202, token, "POST", "maintenance/reconciliations", `{}`)), 2)
	// Security analysis: a request reaches the scanner's queue, and its result
	// decides.
	public, sign := outsideSigner(t, token)
	mavenRepositories(t, s, admin, store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenPut(t, s, token, "intel", "all.zip", "an archive")
	send(200, token, "PUT", "intelligence/feeds/osv", `{"public_keys":[`+string(public)+`],"repository":"intel","max_age_seconds":86400}`)
	send(201, token, "POST", "intelligence/feeds/osv/snapshots", sign(store.IntelligenceManifestType, `{"feed":"osv","version":1,"published_at":"`+time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)+`","archives":{"npm":{"path":"all.zip","sha256":"`+crypt.Digest([]byte("an archive"))+`"}}}`))
	scanner := grantActor(t, d.OwnerDSN, admin.Tenant, "scan-bot", "writer")
	send(200, token, "PUT", "repositories/daily/vulnerability-policy", `{"policy":{"feed":"osv","max_cvss":7,"deny_unscored":false,"scanner_actors":["scan-bot"]}}`)
	send(201, client, "PUT", "repositories/daily/sbom?path=tool-0.txt", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"words","version":"1.0.0","purl":"pkg:npm/words@1.0.0"}]}`)
	send(202, client, "POST", "repositories/daily/scans", `{"path":"tool-0.txt"}`)
	if queue := send(200, scanner, "GET", "repositories/daily/scans/queue", ""); !strings.Contains(queue, "tool-0.txt") {
		t.Error("the scanner's queue", queue)
	}
	if result := send(201, scanner, "POST", "repositories/daily/scans/results", `{"path":"tool-0.txt","artifact_digest":"`+crypt.Digest([]byte("tool 0"))+`","snapshot_version":1,"scanner":"words 1","status":"complete","error":"","isolation":"none","findings":[]}`); !strings.Contains(result, `"decision":"allowed"`) {
		t.Error("the analysis", result)
	}

	waiting := jobs(`kind='artifact.integrity'`)
	t.Log("the migration published", moved.Load(), "more files;", waiting, "checks still wait")
	if waiting < backlog/2 {
		t.Error("the backlog was not long enough to show anything", waiting)
	}
}
