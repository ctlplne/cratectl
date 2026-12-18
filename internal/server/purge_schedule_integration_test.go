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
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/worker"
)

// Scheduled purges (ADR 0165). An administrator schedules, with stock curl,
// purges of a repository's long-retired content, consenting to future
// purges. The worker runs them as that administrator: with max_targets 1, it
// purges one eligible file, runs again at once for the next, and then waits
// out the interval, leaving held and recently retired content alone. A
// purged path cannot be restored. A schedule whose administrator's
// credential has expired disables itself instead of purging, and every run
// and stop is journaled.
func TestScheduledPurgeRunsAsItsAdministratorWithStockCurl(t *testing.T) {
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
	for _, repo := range []string{"sched-files", "sched-lapsed"} {
		if w := api("POST", "/api/v1/repositories", map[string]string{"name": repo, "format": "generic"}, "create-"+repo); w.Code != 201 {
			t.Fatal("create", repo, w.Code, w.Body.String())
		}
	}
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "sched-images", "format": "oci"}, "create-sched-images"); w.Code != 201 {
		t.Fatal("create oci", w.Code, w.Body.String())
	}
	files := map[string]map[string][]byte{
		"sched-files": {
			"app/1.0.tgz": []byte("long-retired release one"),
			"app/1.1.tgz": []byte("long-retired release two"),
			"app/1.2.tgz": []byte("long-retired release under a hold"),
			"app/1.3.tgz": []byte("recently retired release"),
		},
		"sched-lapsed": {"app/1.0.tgz": []byte("retired release of a lapsed schedule")},
	}
	lifecycle := func(repo, p, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, i, repo, p)
		if err != nil {
			t.Fatal(err)
		}
		input := store.ArtifactStateRequest{Path: p, Digest: crypt.Digest(files[repo][p]), Action: action, ExpectedRevision: state.Revision, Reason: "scheduled purge journey " + action}
		if code := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", input, "sched-"+action+"-"+repo+"-"+p).Code; code != 200 {
			t.Fatal(action, repo, p, code)
		}
	}
	for repo, paths := range files {
		for p, body := range paths {
			if w := repairBytes(t, s, token, "PUT", "/r/"+repo+"/"+p, "", body); w.Code != 201 {
				t.Fatal("publish", repo, p, w.Code, w.Body.String())
			}
			lifecycle(repo, p, "delete")
		}
	}
	lifecycle("sched-files", "app/1.2.tgz", "hold")
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant=$1 AND NOT (repository='sched-files' AND path='app/1.3.tgz')`, i.Tenant); err != nil {
		t.Fatal(err)
	}

	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	base := "http://" + listener.Addr().String()
	// schedule PUTs or GETs a schedule with stock curl and returns the status
	// and body.
	schedule := func(credential, repo, method string, body map[string]any, key string) (int, []byte) {
		t.Helper()
		args := []string{"--silent", "--noproxy", "*", "--header", "Authorization: Bearer " + credential, "--request", method, "--output", "-", "--write-out", "\n%{http_code}"}
		if body != nil {
			raw, _ := json.Marshal(body)
			args = append(args, "--header", "Content-Type: application/json", "--header", "Idempotency-Key: "+key, "--data-binary", string(raw))
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, base+"/api/v1/repositories/"+repo+"/purge-schedule")...)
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
		out := map[string]any{"interval_seconds": 3600, "retired_seconds": 3600, "max_targets": 1, "reason": "Purge releases retired over an hour ago",
			"enabled": true, "authorize_future_purges": true, "run_immediately": true, "expected_revision": 0}
		for k, v := range changes {
			out[k] = v
		}
		return out
	}

	// Refusals: a reader, missing consent, too short an interval, an OCI
	// repository, and a stale revision.
	readerToken, _ := crypt.Token()
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "sched-reader", "reader", readerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]struct {
		credential, repo string
		body             map[string]any
		code             int
	}{
		"reader":          {readerToken, "sched-files", settings(nil), 403},
		"without consent": {token, "sched-files", settings(map[string]any{"authorize_future_purges": false}), 400},
		"short interval":  {token, "sched-files", settings(map[string]any{"interval_seconds": 60}), 400},
		"oci":             {token, "sched-images", settings(nil), 400},
		"stale revision":  {token, "sched-files", settings(map[string]any{"expected_revision": 4}), 409},
	} {
		if code, body := schedule(attempt.credential, attempt.repo, "PUT", attempt.body, "sched-refused-"+strings.ReplaceAll(name, " ", "-")); code != attempt.code {
			t.Fatal("refusal", name, code, string(body))
		}
	}
	if code, body := schedule(token, "sched-files", "PUT", settings(nil), "sched-enable-files"); code != 200 || !strings.Contains(string(body), `"revision":1`) {
		t.Fatal("enable", code, string(body))
	}

	// A second administrator, whose credential expires shortly, schedules the
	// other repository for later.
	lapsingToken, _ := crypt.Token()
	lapsesAt := time.Now().Add(4 * time.Second)
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "sched-lapsing-admin", "admin", lapsingToken, lapsesAt); err != nil {
		t.Fatal(err)
	}
	if code, body := schedule(lapsingToken, "sched-lapsed", "PUT", settings(map[string]any{"run_immediately": false}), "sched-enable-lapsed"); code != 200 {
		t.Fatal("enable the lapsing schedule", code, string(body))
	}

	workerToken, _ := crypt.Token()
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "purge-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	workerIdentity, err := s.DB.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	notices := []string{}
	run, stop := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(run, s.DB, s.Blobs, worker.Options{Name: "purge-worker", Identities: []store.WorkerIdentity{workerIdentity}, EventConcurrency: 1,
			IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: 5 * time.Second, Poll: 200 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20,
			MaxEventBytes: 1 << 20, Notice: func(n worker.Notice) {
				if strings.HasPrefix(n.State, "purge_schedule_") {
					mu.Lock()
					notices = append(notices, n.Job+" "+n.State)
					mu.Unlock()
				}
			}})
	}()
	var once sync.Once
	var workerErr error
	stopWorker := func() { once.Do(func() { stop(); workerErr = <-stopped }) }
	defer stopWorker()

	purged := func(repo, p string) bool {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, i, repo, p)
		if err != nil {
			t.Fatal(err)
		}
		return state.Purged
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && !(purged("sched-files", "app/1.0.tgz") && purged("sched-files", "app/1.1.tgz")); time.Sleep(200 * time.Millisecond) {
	}
	for p, want := range map[string]bool{"app/1.0.tgz": true, "app/1.1.tgz": true, "app/1.2.tgz": false, "app/1.3.tgz": false} {
		if purged("sched-files", p) != want {
			t.Fatal("scheduled purge", p, "purged", !want)
		}
	}
	var current store.PurgeSchedule
	if code, body := schedule(token, "sched-files", "GET", nil, ""); code != 200 || json.Unmarshal(body, &current) != nil ||
		current.LastPurged != 1 || current.LastError != "" || current.NextDueAt == nil || time.Until(*current.NextDueAt) < 50*time.Minute || current.AuthorizedActor != i.Actor {
		t.Fatal("schedule after its runs", code, string(body))
	}
	state, err := s.DB.ArtifactState(ctx, i, "sched-files", "app/1.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	restore := store.ArtifactStateRequest{Path: "app/1.0.tgz", Digest: crypt.Digest(files["sched-files"]["app/1.0.tgz"]), Action: "restore", ExpectedRevision: state.Revision, Reason: "restore a purged release"}
	if w := api("PUT", "/api/v1/repositories/sched-files/artifacts/lifecycle", restore, "sched-restore-purged"); w.Code != 410 {
		t.Fatal("a purged release was restored", w.Code, w.Body.String())
	}

	// Once the lapsing administrator's credential has expired, its schedule
	// stops instead of purging.
	time.Sleep(time.Until(lapsesAt) + 500*time.Millisecond)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.purge_schedules SET next_due_at=clock_timestamp() WHERE tenant=$1 AND repository='sched-lapsed'`, i.Tenant); err != nil {
		t.Fatal(err)
	}
	var lapsed store.PurgeSchedule
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if code, body := schedule(token, "sched-lapsed", "GET", nil, ""); code == 200 && json.Unmarshal(body, &lapsed) == nil && !lapsed.Enabled {
			break
		}
	}
	if lapsed.Enabled || lapsed.LastError != "schedule_authorization_unavailable" || purged("sched-lapsed", "app/1.0.tgz") {
		mu.Lock()
		seen := strings.Join(notices, "; ")
		mu.Unlock()
		var row, events string
		_ = owner.QueryRow(ctx, `SELECT row_to_json(p)::text FROM cratectl.purge_schedules p WHERE tenant=$1 AND repository='sched-lapsed'`, i.Tenant).Scan(&row)
		_ = owner.QueryRow(ctx, `SELECT COALESCE(string_agg(payload::text,' | '),'') FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind' LIKE 'repository.purge%'`, i.Tenant).Scan(&events)
		t.Fatal("a schedule whose administrator lapsed ran or stayed enabled", lapsed, seen, row, events)
	}
	stopWorker()
	if workerErr != nil && !errors.Is(workerErr, context.Canceled) {
		t.Fatal("worker", workerErr)
	}

	// The journal names the administrator for each run and the worker for
	// the stop.
	var applied, disabled int
	var actors []string
	if err := owner.QueryRow(ctx, `SELECT count(*) FILTER (WHERE payload::jsonb->>'kind'='repository.purge.applied'),count(*) FILTER (WHERE payload::jsonb->>'kind'='repository.purge_schedule.disabled'),
COALESCE(array_agg(DISTINCT payload::jsonb->>'actor') FILTER (WHERE payload::jsonb->>'kind'='repository.purge.applied'),'{}') FROM cratectl.events WHERE tenant=$1`, i.Tenant).Scan(&applied, &disabled, &actors); err != nil {
		t.Fatal(err)
	}
	if applied != 2 || disabled != 1 || len(actors) != 1 || actors[0] != i.Actor {
		t.Fatal("journal", applied, disabled, actors)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"sched-files purge_schedule_applied_1", "sched-files purge_schedule_applied_1", "sched-lapsed purge_schedule_schedule_authorization_unavailable_0"}
	if strings.Join(notices, ";") != strings.Join(want, ";") {
		t.Fatal("worker notices", notices)
	}
	t.Log("scheduled purge runs:", strings.Join(notices, "; "))
}
