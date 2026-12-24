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
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/worker"
)

// One tenant fills a server with uploads that never end, half of them through
// signed Git LFS links, and with fetches from a source that never answers.
// Another tenant publishes, reads and fetches throughout, and so does one
// that arrives later (ADR 0239). The busy tenant's own excess is refused with
// a time to retry, and once its uploads end everything it sent is there.
func TestBusyTenantLeavesRoomForOthers(t *testing.T) {
	s, d, busyToken, busy := schemaServer(t)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	front := httptest.NewServer(s)
	defer front.Close()
	s.PublicURL = front.URL
	release := make(chan struct{})
	var held atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/slow/") {
			held.Add(1)
			defer held.Add(-1)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte("from the source\n"))
	}))
	defer origin.Close()
	tenant := func(name string) (string, store.Identity) {
		t.Helper()
		token := grantActor(t, d.OwnerDSN, name, "operator", "admin")
		i, err := s.DB.Authenticate(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		return token, i
	}
	quietToken, quiet := tenant("fair-quiet")
	lateToken, late := tenant("fair-late")
	for i, source := range map[store.Identity]string{busy: "slow", quiet: "fast", late: "fast"} {
		mavenRepositories(t, s, i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
			store.Repository{Name: "objects", Format: store.GitLFSFormat, Mode: "hosted", Access: "tenant"},
			store.Repository{Name: "remote", Format: "generic", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
				Upstream: &upstream.Config{URL: origin.URL + "/" + source + "/", Networks: []string{"127.0.0.1/32"}}}})
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 60 * time.Second}
	call := func(token, method, target string, body io.Reader, headers ...string) (int, http.Header, string) {
		r, err := http.NewRequest(method, target, body)
		if err != nil {
			t.Error(err)
			return 0, nil, ""
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		for n := 0; n < len(headers); n += 2 {
			r.Header.Set(headers[n], headers[n+1])
		}
		w, err := client.Do(r)
		if err != nil {
			return 0, nil, err.Error()
		}
		defer w.Body.Close()
		text, _ := io.ReadAll(w.Body)
		return w.StatusCode, w.Header, string(text)
	}
	// works publishes, reads back and fetches from the source.
	works := func(token, label string, round int) {
		t.Helper()
		body := fmt.Sprintf("%s %d\n", label, round)
		path := fmt.Sprintf("%s/r/files/%s-%d.txt", front.URL, label, round)
		if code, _, text := call(token, "PUT", path, strings.NewReader(body)); code != 201 {
			t.Error("publish beside a busy tenant", label, round, code, text)
		}
		if code, _, text := call(token, "GET", path, nil); code != 200 || text != body {
			t.Error("read beside a busy tenant", label, round, code, text)
		}
		if code, _, text := call(token, "GET", fmt.Sprintf("%s/r/remote/%s-%d.txt", front.URL, label, round), nil); code != 200 || text != "from the source\n" {
			t.Error("fetch beside a busy tenant", label, round, code, text)
		}
	}
	works(quietToken, "before", 0)

	// Eight upload links, taken before the flood.
	const uploads = 24
	type link struct {
		href, digest, body string
		header             map[string]string
	}
	links := []link{}
	for n := range 8 {
		body := fmt.Sprintf("object %d\n", n)
		request, _ := json.Marshal(map[string]any{"operation": "upload", "transfers": []string{"basic"}, "objects": []map[string]any{{"oid": crypt.Digest([]byte(body)), "size": len(body)}}})
		code, _, text := call(busyToken, "POST", front.URL+"/lfs/objects/objects/batch", strings.NewReader(string(request)), "Content-Type", gitLFSMedia, "Accept", gitLFSMedia)
		var answer struct {
			Objects []struct {
				Actions map[string]struct {
					Href   string
					Header map[string]string
				}
			}
		}
		if code != 200 || json.Unmarshal([]byte(text), &answer) != nil || len(answer.Objects) != 1 || !strings.Contains(answer.Objects[0].Actions["upload"].Href, "/lfs/_grant/") {
			t.Fatal("upload link", code, text)
		}
		upload := answer.Objects[0].Actions["upload"]
		links = append(links, link{upload.Href, crypt.Digest([]byte(body)), body, upload.Header})
	}

	// Every upload sends its first half and then waits.
	type result struct {
		code   int
		header http.Header
		text   string
	}
	results := make([]result, uploads)
	var flood sync.WaitGroup
	for n := range uploads {
		flood.Go(func() {
			token, target, body, headers := busyToken, fmt.Sprintf("%s/r/files/busy-%d.txt", front.URL, n), fmt.Sprintf("busy %d\n", n), []string{}
			if n < len(links) {
				token, target, body = "", links[n].href, links[n].body
				for name, value := range links[n].header {
					headers = append(headers, name, value)
				}
			}
			from, to := io.Pipe()
			go func() {
				_, _ = io.WriteString(to, body[:4])
				<-release
				_, _ = io.WriteString(to, body[4:])
				_ = to.Close()
			}()
			code, header, text := call(token, "PUT", target, from, headers...)
			_ = from.Close()
			results[n] = result{code, header, text}
		})
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				inUse, capacity, refused := s.TransferAdmission()
				t.Fatal("never happened: ", what, inUse, capacity, refused)
			}
		}
	}
	wait("the busy tenant holds its share", func() bool {
		inUse, _, refused := s.TransferAdmission()
		return inUse == 12 && refused == uploads-12
	})
	for round := range 10 {
		works(quietToken, "quiet", round)
	}
	works(lateToken, "late", 0)
	_, _, before := s.TenantShares()
	if code, header, text := call(busyToken, "GET", front.URL+"/r/files/none.txt", nil); code != 503 || header.Get("Retry-After") != "1" || !strings.Contains(text, "transfer_saturated") {
		t.Fatal("the busy tenant's thirteenth request", code, text)
	}
	// The metrics tell the shares apart from a server that is simply full
	// (ADR 0241): slots are free, and one tenant holds the twelve in use. On a
	// slow host some of the flood is refused before its tenant is known, which
	// is not a refusal for the tenant's share.
	if tenants, largest, limited := s.TenantShares(); tenants != 1 || largest != 12 || before < 1 || before > uploads-12 || limited != before+1 {
		t.Fatal("tenant shares", tenants, largest, before, limited)
	}
	close(release)
	flood.Wait()
	accepted := 0
	for n, r := range results {
		switch {
		case r.code/100 == 2:
			accepted++
			if n < len(links) {
				continue
			}
			if code, _, text := call(busyToken, "GET", fmt.Sprintf("%s/r/files/busy-%d.txt", front.URL, n), nil); code != 200 || text != fmt.Sprintf("busy %d\n", n) {
				t.Error("an accepted upload", n, code, text)
			}
		case r.code == 503 && r.header.Get("Retry-After") == "1":
		case r.code == 0 && (strings.Contains(r.text, "closed") || strings.Contains(r.text, "reset") || strings.Contains(r.text, "broken pipe")):
			// The server answered and closed while the client still sent.
		default:
			t.Error("a flooding upload", n, r.code, r.text)
		}
	}
	if accepted != 12 {
		t.Error("accepted uploads", accepted)
	}

	// Fetches from the source that never answers: one of the four fetch
	// slots stays open for the others.
	release = make(chan struct{})
	var fetches sync.WaitGroup
	refused := atomic.Int32{}
	for n := range 6 {
		fetches.Go(func() {
			if code, _, _ := call(busyToken, "GET", fmt.Sprintf("%s/r/remote/stuck-%d.txt", front.URL, n), nil); code == 503 {
				refused.Add(1)
			} else if code != 200 {
				t.Error("a fetch from the slow source", n, code)
			}
		})
	}
	wait("the busy tenant's fetches hold their share", func() bool { return held.Load() == 3 && refused.Load() == 3 })
	for round := range 5 {
		works(quietToken, "fetching", round)
	}
	works(lateToken, "fetching", 0)
	close(release)
	fetches.Wait()
	wait("every slot is free", func() bool { inUse, _, _ := s.TransferAdmission(); return inUse == 0 && s.fillSlots.inUse() == 0 })
}

// A worker serves the tenants of its queues in turn: with a hundred jobs of
// one tenant waiting in each lane, another tenant's few jobs are done after
// about as many of the first one's, not after all of them.
func TestWorkerServesTenantsInTurn(t *testing.T) {
	s, d, busyToken, busy := schemaServer(t)
	quietToken := grantActor(t, d.OwnerDSN, "turn-quiet", "operator", "admin")
	quiet, err := s.DB.Authenticate(t.Context(), quietToken)
	if err != nil {
		t.Fatal(err)
	}
	const many, few = 100, 5
	for _, side := range []struct {
		token string
		i     store.Identity
		count int
	}{{busyToken, busy, many}, {quietToken, quiet, few}} {
		mavenRepositories(t, s, side.i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
		for n := range side.count {
			mavenPut(t, s, side.token, "files", fmt.Sprintf("file-%d.txt", n), fmt.Sprintf("%s %d\n", side.i.Tenant, n))
		}
	}
	identities := []store.WorkerIdentity{}
	for _, name := range []string{busy.Tenant, quiet.Tenant} {
		identity, err := s.DB.AuthenticateWorker(t.Context(), grantActor(t, d.OwnerDSN, name, "turn-worker", "worker"))
		if err != nil {
			t.Fatal(err)
		}
		identities = append(identities, identity)
	}
	var lock sync.Mutex
	finished := map[string][]string{}
	run, stop := context.WithCancel(t.Context())
	defer stop()
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(run, s.DB, s.Blobs, worker.Options{Name: "turn-worker", Identities: identities, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
			Lease: 10 * time.Second, Poll: 50 * time.Millisecond, Timeout: 10 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, Notice: func(n worker.Notice) {
				if n.State == "succeeded" {
					lock.Lock()
					finished[n.Queue] = append(finished[n.Queue], n.Tenant)
					lock.Unlock()
				}
			}})
	}()
	deadline := time.Now().Add(90 * time.Second)
	for {
		done := 0
		lock.Lock()
		for _, queue := range []string{"events", "integrity"} {
			counts := map[string]int{}
			for _, name := range finished[queue] {
				counts[name]++
			}
			if counts[busy.Tenant] >= many && counts[quiet.Tenant] >= few {
				done++
			}
		}
		lock.Unlock()
		if done == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the jobs did not finish")
		}
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	for _, queue := range []string{"events", "integrity"} {
		served, ahead := 0, 0
		for _, name := range finished[queue] {
			if served == few {
				break
			}
			if name == quiet.Tenant {
				served++
			} else {
				ahead++
			}
		}
		t.Log(queue, "jobs of the busy tenant before the last of the quiet one:", ahead)
		if ahead > 2*few {
			t.Fatal("the quiet tenant waited behind the busy one", queue, ahead)
		}
	}
}
