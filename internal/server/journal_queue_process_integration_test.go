//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Two cratectld servers and two workers share one database. Publishers use
// both servers while each is killed in turn; the workers' queue is small, so
// it fills. Every publication that was answered with 201 is stored, journaled
// once and has its jobs. One that was refused because the queue was full left
// nothing behind. A worker killed over its jobs loses none: the other one
// finishes them, each once. The journal has no gap, and each record carries
// the digest of the one before it.
func TestJournalAndQueuesHoldAcrossKilledServersAndWorkers(t *testing.T) {
	const tenant, capacity = "ledger-process", 40
	f := newReclaimProcesses(t, tenant)
	f.workerArgs = []string{"--event-concurrency", "2", "--integrity-concurrency", "2"}
	first := f.serve("cratectld-ledger-one")
	second, address := f.serveBeside("cratectld-ledger-two")
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	if code, raw := f.request("POST", "/api/v1/repositories", "ledger-repository", map[string]any{"name": "files", "format": "generic", "mode": "hosted"}); code != 0 {
		t.Fatal("repository", string(raw))
	}
	for _, queue := range []string{"events", "integrity"} {
		if code, raw := f.request("PUT", "/api/v1/jobs/queues/"+queue, "ledger-queue-"+queue, map[string]any{"queue": queue, "capacity": capacity, "max_running": 8, "max_attempts": 10, "retry_seconds": 1, "retry_max_seconds": 2}); code != 0 {
			t.Fatal("queue policy", queue, string(raw))
		}
	}
	client := f.client(20 * time.Second)
	put := func(node, path, body string) (int, string) {
		r, err := http.NewRequest("PUT", node+"/r/files/"+path, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		r.Header.Set("Authorization", "Bearer "+f.admin)
		w, err := client.Do(r)
		if err != nil {
			// The server was killed: the outcome is unknown to the client.
			return 0, err.Error()
		}
		defer w.Body.Close()
		text, err := io.ReadAll(w.Body)
		if err != nil {
			return 0, err.Error()
		}
		return w.StatusCode, string(text)
	}
	var lock sync.Mutex
	stored, refused, unknown := map[string]string{}, map[string]string{}, map[string]string{}
	publish := func(node, path string) int {
		body := "contents of " + path + "\n"
		code, text := put(node, path, body)
		lock.Lock()
		defer lock.Unlock()
		switch {
		case code == 201:
			stored[path] = body
			delete(refused, path)
			delete(unknown, path)
		case code == 503 && strings.Contains(text, "durable_queue_full"):
			refused[path] = body
		case code == 0:
			unknown[path] = body
		default:
			t.Error("publication", path, code, text)
		}
		return code
	}
	artifacts := func() map[string]bool {
		t.Helper()
		found := map[string]bool{}
		rows, err := owner.Query(t.Context(), `SELECT path FROM cratectl.artifacts WHERE tenant=$1`, tenant)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				t.Fatal(err)
			}
			found[path] = true
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		return found
	}

	// No worker runs yet: the queue fills, and the rest is refused whole.
	var publishers sync.WaitGroup
	for p := range 6 {
		publishers.Go(func() {
			for n := range 12 {
				publish([]string{f.url(), address}[(p+n)%2], fmt.Sprintf("full/%d-%d.txt", p, n))
			}
		})
	}
	publishers.Wait()
	if len(refused) == 0 || len(stored) == 0 || len(stored) > capacity || len(unknown) != 0 {
		t.Fatal("publications at a full queue", len(stored), len(refused), len(unknown))
	}
	present := artifacts()
	for path := range refused {
		if present[path] {
			t.Fatal("a refused publication was stored", path)
		}
	}
	if len(present) != len(stored) {
		t.Fatal("stored publications", len(present), len(stored))
	}
	t.Log("before a worker: stored", len(stored), "refused", len(refused))

	count := func(condition string) (n int) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.jobs WHERE tenant=$1 AND `+condition, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Workers drain it while publishers go on through servers that are killed
	// in turn. The first worker is frozen until it is seen to hold a job, and
	// then killed over it; a second one takes over.
	left := f.worker()
	stop := make(chan struct{})
	for p := range 6 {
		publishers.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				if publish([]string{f.url(), address}[(p+n)%2], fmt.Sprintf("busy/%d-%d.txt", p, n)) != 201 {
					time.Sleep(20 * time.Millisecond)
				}
			}
		})
	}
	time.Sleep(time.Second)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if err := left.Process.Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		if count(`state='running'`) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker never held a job")
		}
		if err := left.Process.Signal(syscall.SIGCONT); err != nil {
			t.Fatal(err)
		}
	}
	_ = left.Process.Kill()
	_ = left.Wait()
	f.worker()
	time.Sleep(time.Second)
	_ = first.Process.Kill()
	_ = first.Wait()
	time.Sleep(300 * time.Millisecond)
	f.serve("cratectld-ledger-one-again")
	_ = second.Process.Kill()
	_ = second.Wait()
	time.Sleep(time.Second)
	close(stop)
	publishers.Wait()
	if len(unknown) == 0 {
		t.Error("no publication was under way when a server was killed")
	}
	// The client of a refused or cut off publication repeats it.
	for _, again := range []map[string]string{refused, unknown} {
		for path := range again {
			lock.Lock()
			_, done := stored[path]
			lock.Unlock()
			for attempt := 0; !done; attempt++ {
				code := publish(f.url(), path)
				if done = code == 201; !done && (attempt > 200 || code != 503) {
					t.Fatal("repeat", path, code)
				}
				if !done {
					time.Sleep(50 * time.Millisecond)
				}
			}
		}
	}
	present = artifacts()
	for path, body := range stored {
		if !present[path] {
			t.Fatal("an acknowledged publication is missing", path)
		}
		if code, got := f.hosted("GET", "/r/files/"+path, nil); code != 200 || string(got) != body {
			t.Fatal("an acknowledged publication reads differently", path, code)
		}
	}
	if len(present) != len(stored) {
		t.Fatal("publications nobody was told about", len(present), len(stored))
	}

	// Every job ends well, those of the killed worker included.
	for deadline := time.Now().Add(90 * time.Second); count(`state<>'succeeded'`) > 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) || count(`state IN ('failed','cancelled')`) > 0 {
			t.Fatal("jobs left over", count(`state<>'succeeded'`), count(`state='failed'`))
		}
	}
	recovered := count(`generation>1`)

	// The journal: no gap, each record bound to the one before it, one
	// record for each publication, and its jobs with it.
	rows, err := owner.Query(t.Context(), `SELECT e.sequence,e.payload,e.previous_hash,e.hash,(SELECT count(*) FROM cratectl.jobs j WHERE (j.tenant,j.sequence)=(e.tenant,e.sequence) AND j.queue='events'),(SELECT count(*) FROM cratectl.jobs j WHERE (j.tenant,j.sequence)=(e.tenant,e.sequence) AND j.queue='integrity') FROM cratectl.events e WHERE e.tenant=$1 ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	previous, expected := "", int64(1)
	published := map[string]int{}
	for rows.Next() {
		var sequence int64
		var payload, before, hash string
		var events, integrity int
		if err := rows.Scan(&sequence, &payload, &before, &hash, &events, &integrity); err != nil {
			t.Fatal(err)
		}
		if sequence != expected || before != previous || hash != crypt.Digest([]byte(previous+"\n"+payload)) {
			t.Fatal("the journal is broken at", sequence, expected)
		}
		previous, expected = hash, expected+1
		var record struct {
			Kind string          `json:"kind"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(payload), &record); err != nil {
			t.Fatal(err)
		}
		if record.Kind == "artifact.published" {
			var data []struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(record.Data, &data); err != nil || len(data) != 1 {
				t.Fatal("publication record", err, len(data))
			}
			published[data[0].Path]++
			if events != 1 || integrity != 1 {
				t.Fatal("jobs of a publication", data[0].Path, events, integrity)
			}
		}
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	for path := range stored {
		if published[path] < 1 {
			t.Fatal("a publication is not journaled", path)
		}
	}
	if recovered == 0 {
		t.Error("the killed worker held no job")
	}
	t.Log("published", len(stored), "journal records", expected-1, "jobs", count(`true`), "taken over", recovered)
}
