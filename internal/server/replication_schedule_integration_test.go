//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

// An administrator enables a replica's schedule; the worker then runs its
// passes on its own, as that administrator, and moves the next due time one
// interval ahead. Revoking the enabling credential disables the schedule
// with a visible error; only administrators change a schedule.
func TestReplicationSchedulesRunAsTheEnablingAdministrator(t *testing.T) {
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
	feedReader := provision(admin.Tenant, "schedule-reader", "reader")
	enabler := provision("schedule-site", "enabler", "admin")
	other := provision("schedule-site", "second-admin", "admin")
	writer := provision("schedule-site", "schedule-writer", "writer")
	workerToken := provision("schedule-site", "replication-worker", "worker")
	enablerIdentity, err := s.DB.Authenticate(ctx, enabler)
	if err != nil {
		t.Fatal(err)
	}
	workerIdentity, err := s.DB.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	s.UpstreamCredentials["schedule-site/nightly-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	const repo = "nightly"
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, enablerIdentity, store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 60, Deletion: "mirror",
			Source: upstream.Config{URL: base + "/api/v1/repositories/" + repo + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "nightly-feed"}}}})
	files := map[string]string{"build/1/app.tar": "nightly one", "build/2/app.tar": "nightly two"}
	for p, body := range files {
		mavenPut(t, s, owner, repo, p, body)
	}
	type status struct {
		Status store.ReplicationStatus `json:"status"`
	}
	schedule := func(token, body string) (int, status) {
		t.Helper()
		w := mavenHTTP(t, s, token, "PUT", "/api/v1/repositories/"+repo+"/replication/schedule", body)
		var out status
		if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("schedule response", w.Body.String())
		}
		return w.Code, out
	}
	read := func(token string) status {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/api/v1/repositories/"+repo+"/replication/status", "")
		var out status
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("status", w.Code, w.Body.String())
		}
		return out
	}
	if code, _ := schedule(writer, `{"enabled":true}`); code != 403 {
		t.Fatal("a writer enabled a schedule", code)
	}
	for _, body := range []string{`{}`, `{"enabled":"yes"}`, `not json`} {
		if code, _ := schedule(enabler, body); code != 400 {
			t.Fatal("invalid schedule body accepted", body, code)
		}
	}
	if _, _, err := s.DB.DueReplication(ctx, workerIdentity); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a replica without a schedule was due", err)
	}
	code, enabled := schedule(enabler, `{"enabled":true}`)
	if code != 200 || !enabled.Status.ScheduleEnabled || enabled.Status.AuthorizedActor != "enabler" || enabled.Status.NextDueAt == nil {
		t.Fatal("enable schedule", code, enabled)
	}

	// The worker runs the due pass on its own.
	var mu sync.Mutex
	notices := []worker.Notice{}
	run, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- worker.Run(run, s.DB, s.Blobs, worker.Options{Name: "cratectl-replication-worker", Identities: []store.WorkerIdentity{workerIdentity},
			EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: 30 * time.Second, Poll: 100 * time.Millisecond, Timeout: time.Minute,
			MaxObjectBytes: 1 << 30, MaxEventBytes: 1 << 20, Replicate: s.RunScheduledReplication,
			Notice: func(n worker.Notice) { mu.Lock(); notices = append(notices, n); mu.Unlock() }})
	}()
	deadline := time.Now().Add(30 * time.Second)
	for {
		w1 := mavenHTTP(t, s, other, "GET", "/r/"+repo+"/build/1/app.tar", "")
		w2 := mavenHTTP(t, s, other, "GET", "/r/"+repo+"/build/2/app.tar", "")
		if w1.Code == 200 && w2.Code == 200 && w1.Body.String() == files["build/1/app.tar"] && w2.Body.String() == files["build/2/app.tar"] {
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatal("the worker did not run the scheduled pass", w1.Code, w2.Code, notices)
		}
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal("worker", err)
	}
	mu.Lock()
	ran := false
	for _, n := range notices {
		ran = ran || n.Queue == "replication" && n.Job == repo && n.State == "replication_complete"
	}
	mu.Unlock()
	if !ran {
		t.Fatal("no scheduled pass notice", notices)
	}
	after := read(other)
	if after.Status.LastCompleteAt == nil || after.Status.NextDueAt == nil || after.Status.NextDueAt.Before(time.Now().Add(30*time.Second)) || after.Status.EntriesCopied != 2 {
		t.Fatal("status after the scheduled pass", after)
	}
	if _, _, err := s.DB.DueReplication(ctx, workerIdentity); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a replica was due again before its interval", err)
	}

	// A revoked enabling credential disables the schedule with a visible error.
	if err := store.Revoke(ctx, database.OwnerDSN, enabler); err != nil {
		t.Fatal(err)
	}
	owners, err := pgx.Connect(ctx, database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owners.Close(ctx)
	if _, err := owners.Exec(ctx, `UPDATE cratectl.replication_state SET next_due_at=now()-interval '1 second' WHERE tenant='schedule-site' AND repository=$1`, repo); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DB.DueReplication(ctx, workerIdentity); !errors.Is(err, store.ErrReplicationAuthorization) {
		t.Fatal("a schedule ran after its authorizing credential was revoked", err)
	}
	disabled := read(other)
	if disabled.Status.ScheduleEnabled || disabled.Status.LastError != "schedule_authorization_unavailable" || disabled.Status.NextDueAt != nil {
		t.Fatal("status after revocation", disabled)
	}
	if code, again := schedule(other, `{"enabled":true}`); code != 200 || again.Status.AuthorizedActor != "second-admin" || again.Status.LastError != "" {
		t.Fatal("re-enable", code, again)
	}
	if code, off := schedule(other, `{"enabled":false}`); code != 200 || off.Status.ScheduleEnabled || off.Status.AuthorizedActor != "" || off.Status.NextDueAt != nil {
		t.Fatal("disable", code, off)
	}
	if w := mavenHTTP(t, s, other, "GET", "/api/v1/repositories/"+repo+"/replication/schedule", ""); w.Code != 405 || !strings.Contains(w.Body.String(), "method_not_allowed") {
		t.Fatal("schedule GET", w.Code)
	}
}
