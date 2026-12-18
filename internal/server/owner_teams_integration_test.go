//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Owner teams: the stock SCIM client provisions two writers in a mapped
// group, and one of them in a second group, Platform. An administrator makes
// Platform an owner team of a restricted repository. Its member manages the
// repository's labels and grants with stock curl, and a granted reader
// then reads it. The other writer, and the member on another repository,
// are refused. Removing the member from Platform ends its ownership at once,
// though it remains a writer, and adding it back restores ownership. Only an
// administrator sets owner teams.
func TestRepositoryOwnerTeamsFollowSCIMGroupsWithStockClients(t *testing.T) {
	cli := scimClient(t)
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "owner-teams-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "other", Format: "generic", Mode: "hosted", Access: "restricted"})
	reader := provisionReader(t, p, "vault-reader")
	home := t.TempDir()
	scim := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cli, append([]string{"--url", p.base + "/scim/v2"}, args...)...)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "SCIM_CLI_HEADERS=Authorization: Bearer " + p.sourceOwner}
		if err := cmd.Run(); err != nil {
			t.Fatal("scim", args, err, out.String())
		}
		return out.String()
	}
	requests := 0
	call := func(token, method, target, body string) (int, string) {
		t.Helper()
		requests++
		header := filepath.Join(home, "headers-"+strconv.Itoa(requests))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nContent-Type: application/json\nIdempotency-Key: owner-teams-"+strconv.Itoa(requests)+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--header", "@" + header, "--request", method, "--output", "-", "--write-out", "\n%{http_code}"}
		if body != "" {
			args = append(args, "--data-binary", body)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/scim/roles", `{"mappings":{"Engineering":"writer"}}`); code != 200 {
		t.Fatal("role mappings", code, out)
	}
	bob := scimID(t, scim("create", "user", "--user-name", "bob", "--display-name", "Bob Example", "--active", "true"))
	carol := scimID(t, scim("create", "user", "--user-name", "carol", "--display-name", "Carol Example", "--active", "true"))
	scim("create", "group", "--display-name", "Engineering", "--members", `[{"value":"`+bob+`"},{"value":"`+carol+`"}]`)
	platform := scimID(t, scim("create", "group", "--display-name", "Platform", "--members", `[{"value":"`+bob+`"}]`))
	issue := func(actor string) string {
		t.Helper()
		expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		code, out := call(p.sourceOwner, "POST", "/api/v1/credentials", `{"actor":"`+actor+`","role":"writer","expires_at":"`+expires+`","description":"team owner journey"}`)
		var issued struct {
			Token string `json:"token"`
		}
		if code != 201 || json.Unmarshal([]byte(out), &issued) != nil || issued.Token == "" {
			t.Fatal("credential", actor, code, out)
		}
		return issued.Token
	}
	bobToken, carolToken := issue("bob"), issue("carol")
	label := func(token, repo, value string) int {
		t.Helper()
		code, _ := call(token, "PUT", "/api/v1/repositories/"+repo+"/labels", `{"labels": {"stage": "`+value+`"}}`)
		return code
	}
	if code := label(bobToken, "vault", "before"); code != 403 {
		t.Fatal("a writer managed a repository it does not own", code)
	}
	if code, _ := call(bobToken, "PUT", "/api/v1/repositories/vault/owners", `{"owners": [], "teams": ["Platform"]}`); code != 403 {
		t.Fatal("a writer set owner teams", code)
	}
	if code, out := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/owners", `{"owners": [], "teams": ["Platform"]}`); code != 200 || !strings.Contains(out, `"teams":["platform"]`) {
		t.Fatal("set owner teams", code, out)
	}
	if code, out := call(p.sourceOwner, "GET", "/api/v1/repositories/vault/owners", ""); code != 200 || !strings.Contains(out, `"teams":["platform"]`) {
		t.Fatal("owner teams listing", code, out)
	}

	// The team's member manages the repository; others do not.
	if code := label(bobToken, "vault", "owned"); code != 200 {
		t.Fatal("a team owner's label change", code)
	}
	if code, out := call(bobToken, "PUT", "/api/v1/repositories/vault/grants", `{"actor": "vault-reader", "read": true, "write": false}`); code != 200 {
		t.Fatal("a team owner's grant", code, out)
	}
	if code, out := call(p.sourceOwner, "PUT", "/r/vault/notes/a.txt", "vault notes\n"); code != 201 {
		t.Fatal("upload", code, out)
	}
	if code, out := call(reader, "GET", "/r/vault/notes/a.txt", ""); code != 200 || out != "vault notes\n" {
		t.Fatal("the team owner's grant was not effective", code, out)
	}
	if code := label(carolToken, "vault", "intruder"); code != 403 {
		t.Fatal("a writer outside the team managed the repository", code)
	}
	if code := label(bobToken, "other", "intruder"); code != 403 {
		t.Fatal("a team owner managed another repository", code)
	}

	// Membership changes take effect at once.
	scim("modify", "group", platform, "remove", `members[value eq "`+bob+`"]`)
	if code := label(bobToken, "vault", "after-removal"); code != 403 {
		t.Fatal("ownership outlived team membership", code)
	}
	if code, _ := call(bobToken, "GET", "/r/other/missing.txt", ""); code == 401 {
		t.Fatal("removal from the team revoked the writer's credential", code)
	}
	scim("modify", "group", platform, "add", "members", `[{"value":"`+bob+`"}]`)
	if code := label(bobToken, "vault", "restored"); code != 200 {
		t.Fatal("ownership did not return with membership", code)
	}
	// An administrator clearing the teams ends team ownership.
	if code, _ := call(p.sourceOwner, "PUT", "/api/v1/repositories/vault/owners", `{"owners": [], "teams": []}`); code != 200 {
		t.Fatal("clear owner teams", code)
	}
	if code := label(bobToken, "vault", "cleared"); code != 403 {
		t.Fatal("ownership outlived the team's removal", code)
	}
}
