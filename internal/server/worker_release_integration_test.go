//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
)

// DEFECT.0203: a gracefully stopped worker left its unfinished attempt leased.
// The job held the queue's running slot until the lease expired, and the
// reclaim spent an attempt, so a few restarts could fail work that never ran.
func TestStoppedWorkerReleasesItsUnfinishedAttemptAtOnce(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	ctx := context.Background()
	api := lifecycleHTTP(t, s, token)
	objects, e := blob.New(t.TempDir(), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	s.Blobs = objects
	if w := api("POST", "/api/v1/repositories", map[string]any{"name": "packages", "format": "generic"}, "release-repo"); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	// One attempt per cycle: a stop that spent it would fail the job unrun.
	if w := api("PUT", "/api/v1/jobs/queues/integrity", map[string]any{"capacity": 64, "max_running": 1, "max_attempts": 1, "retry_seconds": 1, "retry_max_seconds": 2}, "release-policy"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	data := bytes.Repeat([]byte("owned slowly hashed bytes\n"), 20000)
	if w := repairBytes(t, s, token, "PUT", "/r/packages/slow.bin", "", data); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	workerToken, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, admin.Tenant, "release-worker", "worker", workerToken, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	identity, e := s.DB.AuthenticateWorker(ctx, workerToken)
	if e != nil {
		t.Fatal(e)
	}
	var mu sync.Mutex
	var notices []worker.Notice
	find := func(state string) (worker.Notice, bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, n := range notices {
			if n.Queue == "integrity" && n.Job != "" && n.State == state {
				return n, true
			}
		}
		return worker.Notice{}, false
	}
	wait := func(label, state string) worker.Notice {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if n, ok := find(state); ok {
				return n
			}
		}
		t.Fatal("timed out waiting for", label)
		return worker.Notice{}
	}
	run := func(name string, rate int64) (context.CancelFunc, chan error) {
		work, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			// A one-minute lease: an unreleased attempt would hold the job
			// far longer than this test waits.
			done <- worker.Run(work, s.DB, s.Blobs, worker.Options{Name: name, Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: time.Minute, Poll: 10 * time.Millisecond, Timeout: time.Minute, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, BytesPerSecond: rate, Notice: func(n worker.Notice) {
				mu.Lock()
				notices = append(notices, n)
				mu.Unlock()
			}})
		}()
		return cancel, done
	}
	job := func(id string) store.Job {
		t.Helper()
		w := api("GET", "/api/v1/jobs/"+id, nil, "")
		var j store.Job
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &j) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return j
	}
	cancel, done := run("stopping", 32<<10)
	claimed := wait("the slow hash to start", "running")
	cancel()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if n, ok := find("released"); !ok || n.Job != claimed.Job || n.Generation != claimed.Generation {
		t.Fatalf("stopped worker did not report releasing its attempt: %+v", notices)
	}
	released := job(claimed.Job)
	if released.State != "retry" || released.LastError != "worker_stopped" || released.CycleAttempts != 0 || released.Attempts != 1 || released.Generation != claimed.Generation {
		t.Fatalf("released attempt was left leased or spent the budget: %+v", released)
	}
	if w := api("GET", "/api/v1/jobs/"+claimed.Job+"/observations", nil, ""); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte(`"verified"`)) {
		t.Fatal("stopped attempt recorded an observation", w.Code, w.Body.String())
	}
	mu.Lock()
	notices = nil
	mu.Unlock()
	cancel, done = run("replacement", 0)
	defer func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	}()
	finished := wait("the replacement to finish the released job", "succeeded")
	if finished.Job != claimed.Job || finished.Generation <= claimed.Generation {
		t.Fatalf("replacement did not finish the released job under a newer fence: %+v %+v", finished, claimed)
	}
	if final := job(claimed.Job); final.State != "succeeded" || final.Attempts != 2 || final.CycleAttempts != 1 {
		t.Fatalf("released job did not complete within its single-attempt budget: %+v", final)
	}
}
