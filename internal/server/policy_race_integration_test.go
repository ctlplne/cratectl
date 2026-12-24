//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
)

// Twelve clients download one file without a pause through two daemons. An
// administrator denies its digest, withdraws the reader's grant and revokes a
// credential, each through the first daemon and several times. No request that
// starts after the answer to the change gets the file through either daemon.
// Every refusal is one, never a wrong or a short file, and the file is served
// again once the change is undone.
func TestRefusalsHoldAtOnceAcrossServersUnderLoad(t *testing.T) {
	const tenant, body = "policy-race", "bytes that policy withholds"
	f := newReclaimProcesses(t, tenant)
	f.serve("cratectld-policy-race")
	_, beside := f.serveBeside("cratectld-policy-race-beside")
	if code, out := f.request("POST", "/api/v1/repositories", "create-files", map[string]any{"name": "files", "format": "generic", "mode": "hosted", "access": "restricted"}); code != 0 {
		t.Fatal("create", string(out))
	}
	if code, out := f.hosted("PUT", "/r/files/words.txt", []byte(body)); code != 201 {
		t.Fatal("publish", code, string(out))
	}
	reader := grantActor(t, f.database.OwnerDSN, tenant, "race-reader", "reader")
	var token atomic.Value
	token.Store(reader)
	changes := 0
	change := func(method, path string, payload any) {
		t.Helper()
		changes++
		if code, out := f.request(method, path, fmt.Sprintf("policy-race-%03d", changes), payload); code != 0 {
			t.Fatal(method, path, string(out))
		}
	}
	grant := func(read bool) {
		change("PUT", "/api/v1/repositories/files/grants", map[string]any{"actor": "race-reader", "read": read, "write": false})
	}
	decide := func(decision string) {
		change("PUT", "/api/v1/repositories/files/decisions", map[string]string{"path": "words.txt", "digest": crypt.Digest([]byte(body)), "decision": decision})
	}
	grant(true)

	type download struct {
		start  time.Time
		status int
		exact  bool
		beside bool
	}
	var lock sync.Mutex
	var seen []download
	stop := make(chan struct{})
	var clients sync.WaitGroup
	for n := range 12 {
		clients.Go(func() {
			client, base := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}, f.url()
			if n%2 == 1 {
				base = beside
			}
			for {
				select {
				case <-stop:
					return
				default:
				}
				request, _ := http.NewRequest("GET", base+"/r/files/words.txt", nil)
				request.SetBasicAuth("token", token.Load().(string))
				d := download{start: time.Now(), beside: n%2 == 1}
				response, err := client.Do(request)
				if err == nil {
					data, readErr := io.ReadAll(response.Body)
					response.Body.Close()
					d.status, d.exact = response.StatusCode, readErr == nil && string(data) == body
				}
				lock.Lock()
				seen = append(seen, d)
				lock.Unlock()
			}
		})
	}
	defer clients.Wait()
	defer func() {
		select {
		case <-stop:
		default:
			close(stop)
		}
	}()
	// settle collects what both daemons answered to requests that started
	// after since, once there are enough of them.
	settle := func(stage string, since time.Time, served bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			counts := map[bool]int{}
			lock.Lock()
			for _, d := range seen {
				if d.start.Before(since) {
					continue
				}
				counts[d.beside]++
				if served && (d.status != 200 || !d.exact) || !served && d.status != 403 && d.status != 401 {
					lock.Unlock()
					t.Fatalf("%s: %+v, %s after the change was answered", stage, d, d.start.Sub(since))
				}
			}
			lock.Unlock()
			if counts[true] >= 24 && counts[false] >= 24 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal(stage, "too few downloads", counts)
			}
		}
	}
	settle("before any change", time.Now(), true)
	for round := range 5 {
		for name, step := range map[string][2]func(){"denial": {func() { decide("denied") }, func() { decide("allowed") }}, "withdrawn grant": {func() { grant(false) }, func() { grant(true) }}} {
			step[0]()
			settle(fmt.Sprint(name, " ", round), time.Now(), false)
			step[1]()
			settle(fmt.Sprint("undone ", name, " ", round), time.Now(), true)
		}
	}
	var credentials struct {
		Credentials []struct{ ID, Actor string }
	}
	if code, raw := f.request("GET", "/api/v1/credentials", "", nil); code != 0 || json.Unmarshal(raw, &credentials) != nil {
		t.Fatal("credentials", string(raw))
	}
	revoked := 0
	for _, c := range credentials.Credentials {
		if c.Actor == "race-reader" {
			change("POST", "/api/v1/credentials/"+c.ID+"/revoke", nil)
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatal("the reader's credential", credentials.Credentials)
	}
	settle("a revoked credential", time.Now(), false)
	close(stop)
	clients.Wait()
	served := 0
	for _, d := range seen {
		if d.status == 200 {
			served++
			if !d.exact {
				t.Fatal("a wrong or short file", d)
			}
		} else if d.status != 401 && d.status != 403 {
			t.Fatal("neither served nor refused", d)
		}
	}
	t.Log(len(seen), "downloads,", served, "served")
}
