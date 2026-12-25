//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/observability"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
	"github.com/jackc/pgx/v5"
)

// Projections trail the journal without ever gating access. With no worker
// running, a published package downloads at once with stock curl while the
// projection status reports lag and the activity index lacks it; a failed
// projection job marks the projection stalled until a rebuild requeues it;
// and once a worker runs the index catches up and the status is current.
func TestProjectionsLagWithoutGatingAccess(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "projections-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenPut(t, p.s, p.sourceOwner, "files", "tool/1.0/tool.bin", "tool bytes\n")
	private := t.TempDir()
	header := filepath.Join(private, "auth")
	os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0600)
	get := func(target string) (string, string) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--noproxy", "*", "--header", "@"+header, "--output", "-", "--write-out", "\n%{http_code}", p.base+target)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		return text[n+1:], text[:n]
	}
	status := func() store.ProjectionStatus {
		t.Helper()
		code, body := get("/api/v1/projections")
		var s store.ProjectionStatus
		if code != "200" || json.Unmarshal([]byte(body), &s) != nil {
			t.Fatal("projection status", code, body)
		}
		return s
	}
	// No worker: content is served from authoritative state at once.
	if code, body := get("/r/files/tool/1.0/tool.bin"); code != "200" || body != "tool bytes\n" {
		t.Fatal("download while projections lag", code, body)
	}
	lagging := status()
	if lagging.State != "catching_up" || lagging.Pending == 0 || lagging.ProjectedThrough >= lagging.JournalHead {
		t.Fatal("lag not reported", lagging)
	}
	// The metrics endpoint reports the installation's backlog: every
	// tenant's pending projections and the oldest one's age.
	metricsToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := observability.NewHTTP(p.s, []byte(metricsToken), p.s.TransferAdmission)
	if err != nil {
		t.Fatal(err)
	}
	metrics.SetProjectionBacklog(p.s.DB.ProjectionBacklog)
	scrapeServer := httptest.NewTLSServer(metrics)
	defer scrapeServer.Close()
	backlog := func() (pending int64, lag float64) {
		t.Helper()
		request, _ := http.NewRequest("GET", scrapeServer.URL+"/metrics", nil)
		request.Header.Set("Authorization", "Bearer "+metricsToken)
		response, err := scrapeServer.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		text := string(body)
		if response.StatusCode != 200 || !strings.Contains(text, "cratectl_projection_backlog_readable 1\n") {
			t.Fatal("projection metrics", response.StatusCode, text)
		}
		for _, line := range strings.Split(text, "\n") {
			if value, ok := strings.CutPrefix(line, "cratectl_projection_pending_events "); ok {
				pending, _ = strconv.ParseInt(value, 10, 64)
			}
			if value, ok := strings.CutPrefix(line, "cratectl_projection_lag_seconds "); ok {
				lag, _ = strconv.ParseFloat(value, 64)
			}
		}
		return pending, lag
	}
	otherPending := func() int64 {
		t.Helper()
		w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/api/v1/projections", "")
		var other store.ProjectionStatus
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &other) != nil {
			t.Fatal("other tenant's projection status", w.Code, w.Body.String())
		}
		return other.Pending
	}
	if pending, lag := backlog(); pending != lagging.Pending+otherPending() || lag <= 0 {
		t.Fatal("installation backlog while lagging", pending, lag, lagging.Pending)
	}
	if _, body := get("/api/v1/activity?limit=100"); strings.Contains(body, `"kind":"artifact.published"`) {
		t.Fatal("the index claimed an unprojected event")
	}
	// A failed projection job stalls the projection; rebuild requeues it.
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.jobs SET state='failed',last_error='simulated indexer failure',finished_at=clock_timestamp() WHERE queue='events' AND sequence=(SELECT min(sequence) FROM cratectl.jobs WHERE queue='events' AND state='pending')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if s := status(); s.State != "stalled" || s.Failed != 1 {
		t.Fatal("stall not reported", s)
	}
	if code, body := get("/r/files/tool/1.0/tool.bin"); code != "200" || body != "tool bytes\n" {
		t.Fatal("download while projections are stalled", code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/projections/rebuild", "", "Idempotency-Key", "rebuild-projections"); w.Code != 200 || !strings.Contains(w.Body.String(), `"requeued":1`) {
		t.Fatal("rebuild", w.Code, w.Body.String())
	}
	// A worker catches the index up.
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, "projection-worker", "worker", token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := p.s.DB.AuthenticateWorker(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	work, stop := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() {
		finished <- worker.Run(work, p.s.DB, p.s.Blobs, worker.Options{Name: "projection-http", Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1,
			MaintenanceConcurrency: 1, Lease: 3 * time.Second, Poll: 10 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20})
	}()
	deadline := time.Now().Add(60 * time.Second)
	for status().State != "current" {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("projections did not catch up", status())
		}
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	<-finished
	current := status()
	if current.ProjectedThrough < lagging.JournalHead || current.Pending != 0 || current.Failed != 0 {
		t.Fatal("caught-up status", current)
	}
	if pending, lag := backlog(); pending != otherPending() || (pending == 0) != (lag == 0) {
		t.Fatal("installation backlog after this tenant caught up", pending, lag)
	}
	if _, body := get("/api/v1/activity?limit=1000"); !strings.Contains(body, `"kind":"artifact.published","repository":"files","path":"tool/1.0/tool.bin"`) {
		t.Fatal("the index lacks the published package after catching up", body)
	}
}
