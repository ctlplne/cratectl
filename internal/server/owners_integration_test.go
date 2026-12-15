//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// An administrator delegates a repository to owners. With stock curl an
// owner grants a reader, sets the review policy and labels the repository,
// which the reader then reads; the owner cannot manage another repository or
// set a quota, a non-owner writer cannot manage the repository, owners need
// an administrator to change them, and removing ownership revokes the rights.
func TestRepositoryOwnersManageGrantsPolicyAndLabelsWithCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "owners-other")
	defer done()
	ctx := context.Background()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "team", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "elsewhere", Format: "generic", Mode: "hosted", Access: "restricted"})
	mavenPut(t, p.s, p.sourceOwner, "team", "app/1.0/app.tar", "team app\n")
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	lead, other, reader := provision("team-lead", "writer"), provision("other-writer", "writer"), provision("team-reader", "reader")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, body string) int {
		t.Helper()
		calls++
		header := filepath.Join(private, token[:8]+".header")
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nIdempotency-Key: owners-"+strconv.Itoa(calls)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@" + header, "--request", method}
		if body != "" {
			args = append(args, "--header", "Content-Type: application/json", "--data", body)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		code, _ := strconv.Atoi(out.String())
		return code
	}
	grantReader := `{"actor": "team-reader", "read": true, "write": false}`
	if code := call(lead, "PUT", "/api/v1/repositories/team/grants", grantReader); code != 403 {
		t.Fatal("a writer managed grants before ownership", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/owners", `{"owners": ["team-lead"]}`); code != 403 {
		t.Fatal("a writer made itself an owner", code)
	}
	if code := call(p.sourceOwner, "PUT", "/api/v1/repositories/team/owners", `{"owners": ["team-lead", "team-lead"]}`); code != 200 {
		t.Fatal("administrator sets owners", code)
	}
	// The owner manages the repository it owns.
	if code := call(lead, "PUT", "/api/v1/repositories/team/grants", grantReader); code != 200 {
		t.Fatal("owner grant", code)
	}
	if code := call(reader, "GET", "/r/team/app/1.0/app.tar", ""); code != 200 {
		t.Fatal("the granted reader could not read", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/policy", `{"require_review": true}`); code != 200 {
		t.Fatal("owner policy", code)
	}
	if code := call(reader, "GET", "/r/team/app/1.0/app.tar", ""); code == 200 {
		t.Fatal("unreviewed bytes served after the owner required review", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/labels", `{"labels": {"team": "platform"}}`); code != 200 {
		t.Fatal("owner labels", code)
	}
	if code := call(reader, "GET", "/api/v1/repositories/team/owners", ""); code != 200 {
		t.Fatal("reader reads owners", code)
	}
	// Ownership is scoped: other repositories, quotas and non-owners are refused.
	if code := call(lead, "PUT", "/api/v1/repositories/elsewhere/grants", grantReader); code != 403 {
		t.Fatal("an owner managed another repository", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/quota", `{"max_artifacts": 1}`); code != 403 {
		t.Fatal("an owner set a quota", code)
	}
	if code := call(other, "PUT", "/api/v1/repositories/team/grants", grantReader); code != 403 {
		t.Fatal("a non-owner writer managed grants", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/owners", `{"owners": ["team-lead", "other-writer"]}`); code != 403 {
		t.Fatal("an owner changed the owners", code)
	}
	// Removing ownership revokes the delegated rights.
	if code := call(p.sourceOwner, "PUT", "/api/v1/repositories/team/owners", `{"owners": []}`); code != 200 {
		t.Fatal("clear owners", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/policy", `{"require_review": false}`); code != 403 {
		t.Fatal("a former owner changed policy", code)
	}
	if code := call(lead, "PUT", "/api/v1/repositories/team/labels", `{"labels": {}}`); code != 403 {
		t.Fatal("a former owner changed labels", code)
	}
	if !strings.HasPrefix(p.base, "http://") {
		t.Fatal("unexpected base", p.base)
	}
}
