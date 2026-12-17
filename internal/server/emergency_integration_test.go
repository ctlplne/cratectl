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
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
)

// Emergency access with explicit authority, a deadline and a separate
// audit trail: only the installation owner can issue it, with an operator,
// a reason and at most four hours. The credential administers the tenant,
// appears in the tenant's emergency record and journal, can be revoked by
// the tenant's administrators and stops working when it expires.
func TestEmergencyAccessWithCratectld(t *testing.T) {
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate binary directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	daemon := filepath.Join(binaries, "cratectld")
	p, done := newReplicationPair(t, "emergency-other")
	defer done()
	private := t.TempDir()
	issue := func(want bool, dsn string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(daemon, append([]string{"emergency-access"}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_OWNER_DSN=" + dsn}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			t.Fatal("cratectld emergency-access", args, err, out.String())
		}
		return out.String()
	}
	tenant := p.source.Tenant
	file := func(name string) string { return filepath.Join(private, name) }
	// Refusals: no reason, too long, unknown tenant, no owner authority.
	issue(false, p.ownerDSN, "--tenant", tenant, "--operator", "oncall", "--reason", "short", "--token-file", file("a"))
	issue(false, p.ownerDSN, "--tenant", tenant, "--operator", "oncall", "--reason", "identity provider outage", "--expires-in", "5h", "--token-file", file("b"))
	issue(false, p.ownerDSN, "--tenant", "no-such-tenant", "--operator", "oncall", "--reason", "identity provider outage", "--token-file", file("c"))
	issue(false, "postgres://nobody@127.0.0.1:1/none", "--tenant", tenant, "--operator", "oncall", "--reason", "identity provider outage", "--token-file", file("d"))
	out := issue(true, p.ownerDSN, "--tenant", tenant, "--operator", "oncall", "--reason", "identity provider outage INC-4711", "--expires-in", "30m", "--token-file", file("emergency.token"))
	id := regexp.MustCompile(`ctk_[a-f0-9]{32}`).FindString(out)
	raw, err := os.ReadFile(file("emergency.token"))
	if id == "" || err != nil {
		t.Fatal("emergency credential", out, err)
	}
	token := strings.TrimSpace(string(raw))
	if w := mavenHTTP(t, p.s, token, "POST", "/api/v1/repositories", `{"name": "emergency-fix", "format": "generic", "mode": "hosted", "access": "tenant"}`, "Idempotency-Key", "emergency-repo"); w.Code != 201 {
		t.Fatal("emergency administration", w.Code, w.Body.String())
	}
	// The tenant's administrators see the grant and the journal records it.
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/emergency-access", "")
	var record struct {
		Items []struct {
			CredentialID string `json:"credential_id"`
			Operator     string `json:"operator"`
			Reason       string `json:"reason"`
		} `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &record) != nil || len(record.Items) != 1 || record.Items[0].CredentialID != id || record.Items[0].Operator != "oncall" || !strings.Contains(record.Items[0].Reason, "INC-4711") {
		t.Fatal("emergency record", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/api/v1/emergency-access", ""); !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatal("another tenant saw the grant", w.Body.String())
	}
	head, err := p.s.DB.JournalCheckpoint(context.Background(), p.source)
	if err != nil {
		t.Fatal(err)
	}
	page, err := p.s.DB.JournalPage(context.Background(), p.source, store.JournalRange{Through: head.Sequence, ThroughHash: head.Hash, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if journal, _ := json.Marshal(page); !strings.Contains(string(journal), "identity.emergency_access") || !strings.Contains(string(journal), "INC-4711") || strings.Contains(string(journal), token) {
		t.Fatal("the journal does not record the grant correctly")
	}
	// The tenant's administrators can revoke it.
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials/"+id+"/revoke", `{"grace_seconds": 0}`, "Idempotency-Key", "revoke-emergency"); w.Code != 200 {
		t.Fatal("revoke", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, token, "GET", "/api/v1/repositories", ""); w.Code != 401 {
		t.Fatal("a revoked emergency credential still worked", w.Code)
	}
	// Expiry ends a credential without revocation.
	issue(true, p.ownerDSN, "--tenant", tenant, "--operator", "oncall", "--reason", "short maintenance window", "--expires-in", "2s", "--token-file", file("short.token"))
	raw, _ = os.ReadFile(file("short.token"))
	time.Sleep(3 * time.Second)
	if w := mavenHTTP(t, p.s, strings.TrimSpace(string(raw)), "GET", "/api/v1/repositories", ""); w.Code != 401 {
		t.Fatal("an expired emergency credential still worked", w.Code)
	}
}

// Emergency access notifies the tenant's administrators (ADR 0159): the
// installation owner's grant records, in the same transaction, a delivery
// to each of the tenant's notification endpoints for the event. A worker
// posts the grant (never its token) with a delivery key as the
// Idempotency-Key, retries a receiver that fails, and the administrators
// see each delivery's state. Readers cannot configure endpoints, and
// another tenant's endpoint hears nothing.
func TestEmergencyAccessNotifiesTenantEndpoints(t *testing.T) {
	root, _ := filepath.Abs("../..")
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate binary directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	daemon := filepath.Join(binaries, "cratectld")
	p, done := newReplicationPair(t, "notify-other")
	defer done()
	private := t.TempDir()
	type delivery struct {
		key  string
		body []byte
	}
	var mu sync.Mutex
	var delivered []delivery
	attempts, others := 0, 0
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts == 1 {
			// The first attempt fails; the worker retries it.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		delivered = append(delivered, delivery{r.Header.Get("Idempotency-Key"), body})
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		others++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	endpoint := func(url string) string {
		return `{"upstream": {"url": "` + url + `/hooks/cratectl", "networks": ["127.0.0.1/32"]}, "events": ["identity.emergency_access"]}`
	}
	put := func(want int, token, name, body, key string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, token, "PUT", "/api/v1/notifications/endpoints/"+name, body, "Idempotency-Key", key, "Content-Type", "application/json"); w.Code != want {
			t.Fatal("endpoint", name, w.Code, want, w.Body.String())
		}
	}
	reader := provisionReader(t, p, "notify-reader")
	put(403, reader, "security", endpoint(receiver.URL), "notify-reader-put")
	put(409, p.sourceOwner, "security", `{"upstream": {"url": "`+receiver.URL+`/hooks", "networks": ["127.0.0.1/32"]}, "events": ["artifact.published"]}`, "notify-bad-event")
	put(409, p.sourceOwner, "security", `{"upstream": {"url": "http://example.com/hooks", "networks": ["0.0.0.0/0"]}, "events": ["identity.emergency_access"]}`, "notify-plain-http")
	put(200, p.sourceOwner, "security", endpoint(receiver.URL), "notify-security")
	put(200, p.sourceOwner, "security", endpoint(receiver.URL), "notify-security")
	put(200, p.replicaAdmin, "security", endpoint(other.URL), "notify-other-security")
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/notifications/endpoints", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"security"`) || !strings.Contains(w.Body.String(), "identity.emergency_access") {
		t.Fatal("endpoints", w.Code, w.Body.String())
	}

	// A worker with delivery configured, for the tenant.
	workerToken, _ := crypt.Token()
	if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, "notify-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := p.s.DB.AuthenticateWorker(context.Background(), workerToken)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() {
		stopped <- worker.Run(ctx, p.s.DB, p.s.Blobs, worker.Options{Name: "notify-worker", Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
			Lease: 5 * time.Second, Poll: 50 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20, Deliver: p.s.DeliverNotification})
	}()
	defer func() { stop(); <-stopped }()

	var out bytes.Buffer
	cmd := exec.Command(daemon, "emergency-access", "--tenant", p.source.Tenant, "--operator", "oncall", "--reason", "identity provider outage INC-5150", "--expires-in", "30m", "--token-file", filepath.Join(private, "emergency.token"))
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private, "CRATECTL_OWNER_DSN=" + p.ownerDSN}, &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatal("cratectld emergency-access", err, out.String())
	}
	id := regexp.MustCompile(`ctk_[a-f0-9]{32}`).FindString(out.String())
	token, _ := os.ReadFile(filepath.Join(private, "emergency.token"))
	var got delivery
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		mu.Lock()
		if len(delivered) > 0 {
			got = delivered[0]
		}
		mu.Unlock()
		if got.key != "" || time.Now().After(deadline) {
			break
		}
	}
	var body struct {
		ID, Tenant, Event string
		Sequence          int64
		Data              struct {
			CredentialID string `json:"credential_id"`
			Operator     string
			Reason       string
		}
	}
	if json.Unmarshal(got.body, &body) != nil || body.ID != got.key || body.Tenant != p.source.Tenant || body.Event != "identity.emergency_access" || body.Data.CredentialID != id ||
		body.Data.Operator != "oncall" || !strings.Contains(body.Data.Reason, "INC-5150") || len(token) == 0 || bytes.Contains(got.body, bytes.TrimSpace(token)) {
		t.Fatal("notification", got.key, string(got.body))
	}
	mu.Lock()
	if attempts != 2 || others != 0 {
		t.Fatal("attempts", attempts, "other tenant's deliveries", others)
	}
	mu.Unlock()
	// The administrators see the delivery and its retry; readers do not.
	var deliveries struct {
		Items []store.NotificationDelivery
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/notifications/deliveries", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &deliveries) != nil {
			t.Fatal("deliveries", w.Code, w.Body.String())
		}
		if len(deliveries.Items) == 1 && deliveries.Items[0].State == "succeeded" || time.Now().After(deadline) {
			break
		}
	}
	if len(deliveries.Items) != 1 || deliveries.Items[0].State != "succeeded" || deliveries.Items[0].Key != got.key || deliveries.Items[0].Endpoint != "security" || deliveries.Items[0].Attempts != 2 {
		t.Fatal("delivery record", deliveries.Items)
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/notifications/deliveries", ""); w.Code != 403 {
		t.Fatal("a reader read deliveries", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "DELETE", "/api/v1/notifications/endpoints/security", "", "Idempotency-Key", "notify-remove"); w.Code != 200 {
		t.Fatal("remove", w.Code, w.Body.String())
	}
}
