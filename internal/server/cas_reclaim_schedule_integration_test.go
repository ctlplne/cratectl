//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

// Scheduled CAS reclamation (ADR 0170): with stock curl an administrator
// consents to future reclamation and makes the schedule due. The in-process
// worker then runs it as that administrator. It inventories the storage,
// previews, and admits a reclamation that removes the two aged objects no
// reference holds, while a published object and a recent one stay. The
// schedule records the run and waits out its interval, and the journal
// attributes the inventory and reclamation to the administrator. A reader
// cannot read or set the schedule, and a schedule set without consent or
// with too short an interval is refused. A schedule whose administrator's
// credential has expired disables itself instead of running.
func TestScheduledCASReclamationRunsAsItsAdministratorWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	s, d, token, i := schemaServer(t)
	ctx := context.Background()
	api := lifecycleHTTP(t, s, token)
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "reclaimed", "format": "generic"}, "create-reclaimed"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	old := time.Now().Add(-48 * time.Hour)
	file := func(digest string) string {
		t.Helper()
		f, e := s.Blobs.Open(i.Tenant, digest)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		return f.Name()
	}
	stored := func(digest string) bool {
		f, e := s.Blobs.Open(i.Tenant, digest)
		if e == nil {
			f.Close()
		}
		return e == nil
	}
	orphan := func(body string, aged bool) string {
		t.Helper()
		o, e := s.Blobs.Put(ctx, i.Tenant, strings.NewReader(body), "", -1)
		if e != nil {
			t.Fatal(e)
		}
		if aged {
			if e := os.Chtimes(file(o.Digest), old, old); e != nil {
				t.Fatal(e)
			}
		}
		return o.Digest
	}
	published := []byte("scheduled reclamation keeps referenced bytes")
	if w := repairBytes(t, s, token, "PUT", "/r/reclaimed/kept.txt", "", published); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	kept := crypt.Digest(published)
	if e := os.Chtimes(file(kept), old, old); e != nil {
		t.Fatal(e)
	}
	first, second := orphan("abandoned fill one for the schedule", true), orphan("abandoned fill two for the schedule", true)
	recent := orphan("a fill that may still be live", false)

	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	base := "http://" + listener.Addr().String()
	schedule := func(credential, method string, body map[string]any, key string) (int, []byte) {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--header", "Authorization: Bearer " + credential, "--request", method, "--output", "-", "--write-out", "\n%{http_code}"}
		if body != nil {
			raw, _ := json.Marshal(body)
			args = append(args, "--header", "Content-Type: application/json", "--header", "Idempotency-Key: "+key, "--data-binary", string(raw))
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, base+"/api/v1/maintenance/cas-reclamation-schedule")...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err, out.String())
		}
		text := out.String()
		cut := strings.LastIndex(text, "\n")
		code, _ := strconv.Atoi(text[cut+1:])
		return code, []byte(text[:cut])
	}
	settings := func(changes map[string]any) map[string]any {
		out := map[string]any{"interval_seconds": 3600, "page_size": 100, "reason": "Reclaim bytes that crashed fills abandoned",
			"enabled": true, "authorize_future_reclamation": true, "run_immediately": true, "expected_revision": 0}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}
	reader, _ := crypt.Token()
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "reclaim-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]struct {
		credential string
		body       map[string]any
		want       int
	}{
		"reader":         {reader, settings(nil), 403},
		"no consent":     {token, settings(map[string]any{"authorize_future_reclamation": false}), 400},
		"short interval": {token, settings(map[string]any{"interval_seconds": 60}), 400},
		"stale revision": {token, settings(map[string]any{"expected_revision": 4}), 409},
	} {
		if code, out := schedule(attempt.credential, "PUT", attempt.body, "refused-"+strings.ReplaceAll(name, " ", "-")); code != attempt.want {
			t.Fatal("schedule", name, code, string(out))
		}
	}
	if code, _ := schedule(reader, "GET", nil, ""); code != 403 {
		t.Fatal("a reader read the schedule", code)
	}
	if code, out := schedule(token, "PUT", settings(nil), "enable-reclaim-schedule"); code != 200 {
		t.Fatal("enable", code, string(out))
	}

	// The worker runs the schedule as the administrator.
	workerToken, _ := crypt.Token()
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "reclaim-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	workerIdentity, err := s.DB.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(run, s.DB, s.Blobs, worker.Options{Name: "reclaim-worker", Identities: []store.WorkerIdentity{workerIdentity}, EventConcurrency: 1,
			IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: 5 * time.Second, Poll: 200 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20,
			MaxEventBytes: 1 << 20})
	}()
	stopWorker := func() {
		stop()
		if err := <-stopped; err != nil && !errors.Is(err, context.Canceled) {
			t.Error("worker", err)
		}
	}
	defer func() {
		if run.Err() == nil {
			stopWorker()
		}
	}()
	var state store.CASReclaimSchedule
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		code, out := schedule(token, "GET", nil, "")
		if code != 200 || json.Unmarshal(out, &state) != nil {
			t.Fatal("read schedule", code, string(out))
		}
		if state.LastRunAt != nil {
			break
		}
	}
	if state.LastRunAt == nil || state.Phase != "idle" || state.LastReclaimed != 2 || state.LastError != "" || state.Run != 1 || state.NextDueAt == nil ||
		time.Until(*state.NextDueAt) < 50*time.Minute || time.Until(*state.NextDueAt) > 61*time.Minute {
		t.Fatalf("schedule after its run: %+v", state)
	}
	if stored(first) || stored(second) || !stored(kept) || !stored(recent) {
		t.Fatal("scheduled reclamation removed the wrong objects", stored(first), stored(second), stored(kept), stored(recent))
	}
	if w := repairBytes(t, s, token, "GET", "/r/reclaimed/kept.txt", "", nil); w.Code != 200 || w.Body.String() != string(published) {
		t.Fatal("a referenced object was not served after reclamation", w.Code)
	}
	var actors []string
	rows, err := owner.Query(ctx, `SELECT payload::jsonb->>'kind'||' '||(payload::jsonb->>'actor') FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind' IN
 ('storage.inventory.requested','storage.cas.reclaim.requested','storage.cas_reclaim_schedule.finished') ORDER BY sequence`, i.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	actors, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || strings.Join(actors, ",") != "storage.inventory.requested "+i.Actor+",storage.cas.reclaim.requested "+i.Actor+",storage.cas_reclaim_schedule.finished reclaim-worker" {
		t.Fatal("journaled run", err, actors)
	}

	// A schedule whose administrator's credential expired disables itself.
	lapsing, _ := crypt.Token()
	lapsesAt := time.Now().Add(3 * time.Second)
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "lapsing-admin", "admin", lapsing, lapsesAt); err != nil {
		t.Fatal(err)
	}
	if code, out := schedule(lapsing, "PUT", settings(map[string]any{"run_immediately": false, "expected_revision": state.Revision}), "lapsing-schedule"); code != 200 {
		t.Fatal("lapsing schedule", code, string(out))
	}
	time.Sleep(time.Until(lapsesAt) + time.Second)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.cas_reclaim_schedules SET next_due_at=clock_timestamp() WHERE tenant=$1`, i.Tenant); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		code, out := schedule(token, "GET", nil, "")
		if code != 200 || json.Unmarshal(out, &state) != nil {
			t.Fatal("read schedule", code, string(out))
		}
		if !state.Enabled {
			break
		}
	}
	if state.Enabled || state.LastError != "schedule_authorization_unavailable" || state.Run != 1 || state.AuthorizedActor != "lapsing-admin" {
		t.Fatalf("a lapsed administrator's schedule: %+v", state)
	}
	stopWorker()
}
