//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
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
