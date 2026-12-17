//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// scimClient finds the stock scim2-cli; integration never silently skips.
func scimClient(t *testing.T) string {
	t.Helper()
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		path := filepath.Join(dir, "scim2")
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path
		}
	}
	root, _ := filepath.Abs("../..")
	path := filepath.Join(root, ".cache/cratectl-scim-venv/bin/scim2")
	if _, err := os.Stat(path); err != nil {
		t.Fatal("stock scim2-cli is required; integration never silently skips")
	}
	return path
}

// Stock scim2-cli provisions cratectl accounts and groups: its conformance
// checker passes against the server, and accounts it creates, groups and
// deactivates govern which cratectl credentials those accounts may hold.
func TestSCIMProvisionsAccounts(t *testing.T) {
	cli := scimClient(t)
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "scim-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	home := t.TempDir()
	scim := func(args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cli, append([]string{"--url", p.base + "/scim/v2"}, args...)...)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "SCIM_CLI_HEADERS=Authorization: Bearer " + p.sourceOwner}
		err := cmd.Run()
		return out.String(), err
	}
	requests := 0
	get := func(token, method, target, body string, extra ...string) (string, string) {
		t.Helper()
		requests++
		header := filepath.Join(home, "headers-"+strconv.Itoa(requests))
		os.WriteFile(header, []byte("Authorization: Bearer "+token+"\nContent-Type: application/json\n"+strings.Join(extra, "")), 0600)
		var out bytes.Buffer
		args := []string{"--silent", "--noproxy", "*", "--header", "@" + header, "--request", method, "--output", "-", "--write-out", "\n%{http_code}"}
		if body != "" {
			args = append(args, "--data-binary", body)
		}
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		return text[n+1:], text[:n]
	}

	// The stock conformance checker passes.
	report, err := scim("test", "--check-status-code", "--check-content-type", "-v")
	t.Log(report)
	if err != nil || strings.Contains(report, "ERROR") || strings.Contains(report, "CRITICAL") {
		t.Fatal("scim2 test reported failures", err)
	}

	// Map a group to writer, then provision an account into it.
	if code, body := get(p.sourceOwner, "PUT", "/api/v1/scim/roles", `{"mappings":{"Engineering":"writer"}}`); code != "200" {
		t.Fatal("role mappings", code, body)
	}
	created, err := scim("create", "user", "--user-name", "alice", "--display-name", "Alice Example", "--active", "true")
	if err != nil {
		t.Fatal("create user", err, created)
	}
	alice := scimID(t, created)
	group, err := scim("create", "group", "--display-name", "Engineering", "--members", `[{"value":"`+alice+`"}]`)
	if err != nil {
		t.Fatal("create group", err, group)
	}
	groupID := scimID(t, group)
	if out, err := scim("query", "user", alice); err != nil || !strings.Contains(out, groupID) {
		t.Fatal("the account lacks its group", err, out)
	}
	issue := func(role string) (string, string) {
		t.Helper()
		expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		code, body := get(p.sourceOwner, "POST", "/api/v1/credentials", `{"actor":"alice","role":"`+role+`","expires_at":"`+expires+`","description":"scim account"}`,
			"Idempotency-Key: scim-issue-"+strconv.Itoa(requests)+"\n")
		var issued struct {
			Token string `json:"token"`
		}
		json.Unmarshal([]byte(body), &issued)
		return code, issued.Token
	}
	if code, _ := issue("admin"); code != "409" {
		t.Fatal("an admin credential beyond the account's writer group was issued", code)
	}
	code, writer := issue("writer")
	if code != "201" || writer == "" {
		t.Fatal("writer credential", code)
	}
	if code, body := get(writer, "PUT", "/r/files/scim/1.0/a.txt", "alpha\n"); code != "201" {
		t.Fatal("writer upload", code, body)
	}

	// Deactivating the account revokes its credentials at once.
	if out, err := scim("modify", "user", alice, "replace", "active", "false"); err != nil {
		t.Fatal("deactivate", err, out)
	}
	if code, _ := get(writer, "GET", "/r/files/scim/1.0/a.txt", ""); code != "401" {
		t.Fatal("a deactivated account's credential still works", code)
	}
	if code, _ := issue("reader"); code != "409" {
		t.Fatal("a deactivated account was issued a credential", code)
	}

	// Reactivated, removing the account from its only mapped group revokes
	// credentials above what remains (none).
	if out, err := scim("modify", "user", alice, "replace", "active", "true"); err != nil {
		t.Fatal("reactivate", err, out)
	}
	code, reader := issue("reader")
	if code != "201" {
		t.Fatal("reader credential", code)
	}
	if code, _ := get(reader, "GET", "/r/files/scim/1.0/a.txt", ""); code != "200" {
		t.Fatal("reader download", code)
	}
	if out, err := scim("modify", "group", groupID, "remove", `members[value eq "`+alice+`"]`); err != nil {
		t.Fatal("remove member", err, out)
	}
	if code, _ := get(reader, "GET", "/r/files/scim/1.0/a.txt", ""); code != "401" {
		t.Fatal("an ungrouped account's credential still works", code)
	}

	// Lowering the group's mapping revokes credentials above the new role.
	if out, err := scim("modify", "group", groupID, "add", "members", `[{"value":"`+alice+`"}]`); err != nil {
		t.Fatal("re-add member", err, out)
	}
	code, writer = issue("writer")
	if code != "201" {
		t.Fatal("writer credential after regrouping", code)
	}
	if code, body := get(p.sourceOwner, "PUT", "/api/v1/scim/roles", `{"mappings":{"engineering":"reader"}}`); code != "200" {
		t.Fatal("lower mapping", code, body)
	}
	if code, _ := get(writer, "GET", "/r/files/scim/1.0/a.txt", ""); code != "401" {
		t.Fatal("a writer credential survived lowering the group to reader", code)
	}

	// Another tenant sees none of these accounts.
	if code, body := get(p.replicaAdmin, "GET", "/scim/v2/Users?filter="+strings.ReplaceAll(`userName eq "alice"`, " ", "%20"), ""); code != "200" || !strings.Contains(body, `"totalResults":0`) {
		t.Fatal("tenant isolation", code, body)
	}
	// Non-administrators cannot provision.
	code, reader = issue("reader")
	if code != "201" {
		t.Fatal("reader credential", code)
	}
	if code, _ := get(reader, "GET", "/scim/v2/Users", ""); code != "403" {
		t.Fatal("a reader listed SCIM accounts", code)
	}

	// Deleting the account revokes everything it holds and leaves its group.
	if out, err := scim("delete", "user", alice); err != nil {
		t.Fatal("delete", err, out)
	}
	if code, _ := get(reader, "GET", "/r/files/scim/1.0/a.txt", ""); code != "401" {
		t.Fatal("a deleted account's credential still works", code)
	}
	if out, err := scim("query", "group", groupID); err != nil || strings.Contains(out, alice) {
		t.Fatal("the deleted account is still a member", err, out)
	}
}

func scimID(t *testing.T, out string) string {
	t.Helper()
	start := strings.IndexByte(out, '{')
	var v struct {
		ID string `json:"id"`
	}
	if start < 0 || json.Unmarshal([]byte(out[start:strings.LastIndexByte(out, '}')+1]), &v) != nil || v.ID == "" {
		t.Fatal("no resource id in scim2 output", out)
	}
	return v.ID
}

// A provisioning credential (ADR 0123) lets an identity provider manage
// accounts and groups with SCIM and reaches nothing else: no repository, no
// management API (role mappings and credentials included), and no registry
// path. An administrator issues and revokes it like any credential.
func TestSCIMProvisioningCredentialReachesOnlySCIM(t *testing.T) {
	cli := scimClient(t)
	p, done := newReplicationPair(t, "scim-provisioner-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/r/files/readme.txt", "hello"); w.Code != 201 {
		t.Fatal("seed", w.Code, w.Body.String())
	}
	home := t.TempDir()
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials", `{"actor":"idp-scim","role":"provisioner","expires_at":"`+expires+`","description":"identity provider provisioning"}`,
		"Idempotency-Key", "scim-provisioner-issue", "Content-Type", "application/json")
	var issued struct {
		ID, Token, Role string
	}
	if w.Code != 201 && w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &issued) != nil || issued.Token == "" || issued.Role != "provisioner" {
		t.Fatal("issue a provisioning credential", w.Code, w.Body.String())
	}
	scim := func(token string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(cli, append([]string{"--url", p.base + "/scim/v2"}, args...)...)
		cmd.Stdout, cmd.Stderr = &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "SCIM_CLI_HEADERS=Authorization: Bearer " + token}
		err := cmd.Run()
		return out.String(), err
	}
	created, err := scim(issued.Token, "create", "user", "--user-name", "bob", "--display-name", "Bob Example", "--active", "true")
	if err != nil {
		t.Fatal("create user with the provisioning credential", err, created)
	}
	bob := scimID(t, created)
	group, err := scim(issued.Token, "create", "group", "--display-name", "Operations", "--members", `[{"value":"`+bob+`"}]`)
	if err != nil {
		t.Fatal("create group with the provisioning credential", err, group)
	}
	if out, err := scim(issued.Token, "query", "user", bob); err != nil || !strings.Contains(out, scimID(t, group)) {
		t.Fatal("query with the provisioning credential", err, out)
	}
	// Nothing outside SCIM accepts it.
	for _, request := range [][2]string{{"GET", "/api/v1/repositories"}, {"GET", "/r/files/readme.txt"}, {"GET", "/api/v1/scim/roles"},
		{"PUT", "/api/v1/scim/roles"}, {"POST", "/api/v1/credentials"}, {"GET", "/api/v1/session"}, {"GET", "/api/v1/search?q=readme"}} {
		if w := mavenHTTP(t, p.s, issued.Token, request[0], request[1], `{"mappings":{"Operations":"admin"}}`, "Idempotency-Key", "scim-provisioner-refused", "Content-Type", "application/json"); w.Code != 401 {
			t.Fatal("a provisioning credential reached", request, w.Code, w.Body.String())
		}
	}
	// It cannot be used against another tenant, and revocation ends it.
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/scim/v2/Users?filter="+url.QueryEscape(`userName eq "bob"`), ""); w.Code != 200 || strings.Contains(w.Body.String(), bob) {
		t.Fatal("another tenant saw the provisioned account", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/credentials/"+issued.ID+"/revoke", `{"grace_seconds": 0}`, "Idempotency-Key", "scim-provisioner-revoke", "Content-Type", "application/json"); w.Code != 200 {
		t.Fatal("revoke", w.Code, w.Body.String())
	}
	if out, err := scim(issued.Token, "query", "user", bob); err == nil {
		t.Fatal("a revoked provisioning credential still provisioned", out)
	}
}
