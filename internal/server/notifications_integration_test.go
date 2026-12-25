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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

// hookReceiver keeps the messages that a webhook got, in order.
type hookReceiver struct {
	mu       sync.Mutex
	messages []hookMessage
	refused  []string
}

type hookMessage struct {
	ID, Tenant, Actor, Event string
	Sequence                 int64
	Data                     json.RawMessage
	Omitted                  bool `json:"data_omitted"`
}

func (h *hookReceiver) serve(t *testing.T, before func(*http.Request)) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if before != nil {
			before(r)
		}
		var m hookMessage
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		h.mu.Lock()
		defer h.mu.Unlock()
		if err != nil || json.Unmarshal(raw, &m) != nil || m.ID == "" || r.Header.Get("Idempotency-Key") != m.ID {
			h.refused = append(h.refused, string(raw))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		h.messages = append(h.messages, m)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func (h *hookReceiver) events() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []string{}
	for _, m := range h.messages {
		out = append(out, m.Event)
	}
	slices.Sort(out)
	return out
}

func eventually(t *testing.T, what string, limit time.Duration, met func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !met(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not in time: " + what)
		}
	}
}

// A tenant's webhooks receive the changes that they select, each once, after
// the change was made and never for one that was refused. A selection can name
// one kind of event, a family or an ending, and some repositories.
func TestWebhooksReceiveTheChangesTheySelect(t *testing.T) {
	p, done := newReplicationPair(t, "hooks-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "apps", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "tools", Format: "generic", Mode: "hosted", Access: "tenant"})
	put := func(want int, name, selection string) {
		t.Helper()
		url, _, _ := strings.Cut(name, " ")
		body := `{"upstream":{"url":"` + url + `/hook","networks":["127.0.0.1/32"]},` + selection + `}`
		_, name, _ = strings.Cut(name, " ")
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/notifications/endpoints/"+name, body, "Idempotency-Key", fmt.Sprintf("hook-%s-%d", name, time.Now().UnixNano())); w.Code != want {
			t.Fatal(name, selection, w.Code, w.Body.String())
		}
	}
	published, releases, labels, silent := &hookReceiver{}, &hookReceiver{}, &hookReceiver{}, &hookReceiver{}
	put(200, published.serve(t, nil)+" published", `"events":["*.published"],"repositories":["apps"]`)
	put(200, releases.serve(t, nil)+" releases", `"events":["release.*"]`)
	put(200, labels.serve(t, nil)+" labels", `"events":["repository.labels.changed","storage.sweep.succeeded"]`)
	nowhere := silent.serve(t, nil)
	for _, bad := range []string{`"events":[]`, `"events":["*"]`, `"events":["*.*"]`, `"events":["release"]`, `"events":["release*"]`, `"events":["releases.*"]`, `"events":["artifact.publish"]`, `"events":["storage.sweep."]`,
		`"events":["job.*"]`, `"events":["notification.*"]`, `"events":["release.*","release.*"]`, `"events":["*.published"],"repositories":["Apps"]`, `"events":["*.published"],"repositories":["apps","apps"]`} {
		put(409, nowhere+" silent", bad)
	}
	var kinds struct{ Items []string }
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/notifications/events", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &kinds) != nil || !slices.Contains(kinds.Items, "release.created") {
		t.Fatal("events", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, provisionReader(t, p, "hook-reader"), "GET", "/api/v1/notifications/events", ""); w.Code != 403 {
		t.Fatal("a reader listed the events", w.Code)
	}

	change := func(want int, method, path, body, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, method, "/api/v1/"+path, body, "Idempotency-Key", key); w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
	}
	mavenPut(t, p.s, p.sourceOwner, "apps", "app.txt", "app")
	mavenPut(t, p.s, p.sourceOwner, "tools", "tool.txt", "tool")
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/r/apps/app.txt", "other bytes"); w.Code != 409 {
		t.Fatal("republished", w.Code)
	}
	for range 2 {
		change(200, "PUT", "repositories/tools/labels", `{"labels":{"team":"words"}}`, "hook-labels")
		change(201, "POST", "releases", `{"name":"app","version":"1.0","artifacts":[{"repository":"apps","path":"app.txt"}]}`, "hook-release")
	}
	change(409, "POST", "releases", `{"name":"app","version":"1.0","artifacts":[{"repository":"apps","path":"app.txt"}]}`, "hook-release-again")
	files := []string{}
	for n := range 45 {
		path := fmt.Sprintf("%spart-%02d.bin", strings.Repeat("a-long-directory-name/", 88), n)
		mavenPut(t, p.s, p.sourceOwner, "tools", path, fmt.Sprint(n))
		files = append(files, `{"repository":"tools","path":"`+path+`"}`)
	}
	change(201, "POST", "releases", `{"name":"large","version":"1.0","artifacts":[`+strings.Join(files, ",")+`]}`, "hook-large")
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "apps", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenPut(t, p.rs, p.replicaAdmin, "apps", "app.txt", "of another tenant")

	identity, err := p.s.DB.AuthenticateWorker(t.Context(), grantActor(t, p.ownerDSN, p.source.Tenant, "hook-worker", "worker"))
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(run, p.s.DB, p.s.Blobs, worker.Options{Name: "hook-worker", Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1, DeliveryConcurrency: 2,
			Lease: 5 * time.Second, Poll: 50 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, Deliver: p.s.DeliverNotification})
	}()
	defer func() { stop(); <-stopped }()
	unfinished := func() (n int) {
		if err := p.s.DB.Tx(t.Context(), p.source, false, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.jobs WHERE queue='events' AND state NOT IN ('succeeded')`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	eventually(t, "every delivery", 60*time.Second, func() bool { return unfinished() == 0 })
	for name, got := range map[string][2][]string{
		"published": {published.events(), {"artifact.published"}},
		"releases":  {releases.events(), {"release.created", "release.created"}},
		"labels":    {labels.events(), {"repository.labels.changed"}},
		"silent":    {silent.events(), {}},
	} {
		if !slices.Equal(got[0], got[1]) {
			t.Error(name, "received", got[0], "of", got[1])
		}
	}
	for _, h := range []*hookReceiver{published, releases, labels, silent} {
		if len(h.refused) != 0 {
			t.Error("messages that do not carry their key", h.refused)
		}
		for _, m := range h.messages {
			if m.Tenant != p.source.Tenant || m.Actor != p.source.Actor || m.Sequence < 1 || m.Omitted != (len(m.Data) == 0) {
				t.Errorf("message %+v", m)
			}
		}
	}
	var artifacts []store.Artifact
	if len(published.messages) == 1 && (json.Unmarshal(published.messages[0].Data, &artifacts) != nil || len(artifacts) != 1 || artifacts[0].Repository != "apps" || artifacts[0].Path != "app.txt") {
		t.Error("the record of a publication", string(published.messages[0].Data))
	}
	sizes := []int{}
	for _, m := range releases.messages {
		sizes = append(sizes, len(m.Data))
	}
	if slices.Max(sizes) == 0 || slices.Min(sizes) != 0 {
		t.Error("one release fits a message, and the other is left out", sizes)
	}
}

// A receiver that does not answer delays neither the projections of events nor
// another tenant's deliveries, and gets its messages when it answers again.
func TestASilentWebhookHoldsUpNothingElse(t *testing.T) {
	p, done := newReplicationPair(t, "hooks-quiet")
	defer done()
	answer := make(chan struct{})
	answers := sync.OnceFunc(func() { close(answer) })
	defer answers()
	silent, quiet := &hookReceiver{}, &hookReceiver{}
	silentURL := silent.serve(t, func(r *http.Request) {
		select {
		case <-answer:
		case <-r.Context().Done():
		}
	})
	quietURL := quiet.serve(t, nil)
	const many, few = 20, 5
	identities := []store.WorkerIdentity{}
	for _, side := range []struct {
		s     *Server
		i     store.Identity
		token string
		url   string
		count int
		dsn   string
	}{{p.s, p.source, p.sourceOwner, silentURL, many, p.ownerDSN}, {p.rs, p.replica, p.replicaAdmin, quietURL, few, p.replicaDSN}} {
		mavenRepositories(t, side.s, side.i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
		if w := mavenHTTP(t, side.s, side.token, "PUT", "/api/v1/notifications/endpoints/hook", `{"upstream":{"url":"`+side.url+`/hook","networks":["127.0.0.1/32"]},"events":["*.published"]}`, "Idempotency-Key", "silent-hook-1"); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if w := mavenHTTP(t, side.s, side.token, "PUT", "/api/v1/jobs/queues/events", `{"queue":"events","capacity":1000,"max_running":2,"max_attempts":100,"retry_seconds":1,"retry_max_seconds":1}`, "Idempotency-Key", "silent-queue-1"); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		for n := range side.count {
			mavenPut(t, side.s, side.token, "files", fmt.Sprintf("file-%d.txt", n), fmt.Sprint(n))
		}
		identity, err := side.s.DB.AuthenticateWorker(t.Context(), grantActor(t, side.dsn, side.i.Tenant, "hook-worker", "worker"))
		if err != nil {
			t.Fatal(err)
		}
		identities = append(identities, identity)
	}
	run, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(run, p.s.DB, p.s.Blobs, worker.Options{Name: "hook-worker", Identities: identities, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1, DeliveryConcurrency: 2,
			Lease: 30 * time.Second, Poll: 50 * time.Millisecond, Timeout: 8 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, Deliver: p.s.DeliverNotification})
	}()
	defer func() { stop(); <-stopped }()
	projections := func(i store.Identity) (n int) {
		if err := p.s.DB.Tx(t.Context(), i, false, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.jobs WHERE queue='events' AND kind<>$1 AND state<>'succeeded'`, store.NotificationKind).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	begun := time.Now()
	eventually(t, "the projections and the other tenant's deliveries", 30*time.Second, func() bool {
		return projections(p.source) == 0 && projections(p.replica) == 0 && len(quiet.events()) == few
	})
	t.Log("beside a silent receiver, after", time.Since(begun).Round(time.Millisecond))
	if got := silent.events(); len(got) != 0 {
		t.Fatal("the silent receiver answered", got)
	}
	answers()
	eventually(t, "the deliveries to the receiver that answers again", 60*time.Second, func() bool {
		silent.mu.Lock()
		defer silent.mu.Unlock()
		seen := map[string]bool{}
		for _, m := range silent.messages {
			seen[m.ID] = true
		}
		return len(seen) == many
	})
}
