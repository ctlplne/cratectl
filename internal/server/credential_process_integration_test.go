//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestCredentialAdministrationRevokesAndRotatesAcrossClients issues, lists,
// rotates and revokes tenant service credentials with the candidate cratectl
// CLI and the API, and checks the effect on the stock huggingface_hub client,
// on a transfer grant issued before revocation, on another tenant and on a
// second server over the same database (ADR 0092).
func TestCredentialAdministrationRevokesAndRotatesAcrossClients(t *testing.T) {
	hfCLI, err := exec.LookPath("hf")
	if err != nil {
		t.Fatal("stock hf (huggingface_hub) is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("actual candidate CLI directory required")
	}
	if !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	cli := filepath.Join(binaries, "cratectl")
	s, database, operator, admin := schemaServer(t)
	ctx := context.Background()
	const repo = "models"
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	owner, err := pgx.Connect(ctx, database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)

	private := t.TempDir()
	secret := func(name, value string) string {
		t.Helper()
		path := filepath.Join(private, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	readToken := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("token file", err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal("token file mode", info.Mode(), err)
		}
		return strings.TrimSpace(string(data))
	}
	var tokens []string // every token value, to prove none is ever printed or journaled
	tokens = append(tokens, operator)
	var outputs bytes.Buffer
	calls := 0
	cratectl := func(token string, args ...string) (map[string]any, error) {
		t.Helper()
		calls++
		var out bytes.Buffer
		cmd := exec.Command(cli, append([]string{"--url", server.URL, "--token-file", secret("caller-"+strconv.Itoa(calls), token)}, args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + private}
		err := cmd.Run()
		outputs.Write(out.Bytes())
		var body map[string]any
		_ = json.Unmarshal(bytes.TrimSpace(out.Bytes()), &body)
		return body, err
	}
	call := func(method, path, token string, body []byte, key string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		outputs.Write(w.Body.Bytes())
		return w
	}
	expires := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	request := func(actor, role, description string) string {
		return `{"actor":"` + actor + `","role":"` + role + `","expires_at":"` + expires + `","description":"` + description + `"}`
	}
	runs := 0
	hf := func(token string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "hf", strconv.Itoa(runs))
		var out bytes.Buffer
		cmd := exec.Command(hfCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = private, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(hfCLI) + ":/usr/bin:/bin", "HOME=" + home, "HF_HOME=" + filepath.Join(home, "hf"),
			"HF_ENDPOINT=" + server.URL + "/huggingface/" + repo, "HF_HUB_DISABLE_XET=1", "HF_HUB_DISABLE_TELEMETRY=1", "DO_NOT_TRACK=1",
			"HF_HUB_DISABLE_UPDATE_CHECK=1", "HF_HUB_DISABLE_PROGRESS_BARS=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "HF_TOKEN=" + token}
		err := cmd.Run()
		return out.String(), err
	}
	whoami := func(token string) int {
		t.Helper()
		return call("GET", "/api/v1/session", token, nil, "").Code
	}

	// Issue with the CLI: the token goes only to a new private file.
	writerFile := filepath.Join(private, "writer.token")
	if body, err := cratectl(operator, "--method", "POST", "--path", "/api/v1/credentials", "--idempotency-key", "issue-writer-1",
		"--body-file", secret("issue-writer.json", request("ci-publisher", "writer", "CI publisher")), "--token-output", writerFile); err != nil || body["token"] != "written to --token-output" {
		t.Fatal("issue writer", body, err, outputs.String())
	}
	writer := readToken(writerFile)
	tokens = append(tokens, writer)
	replay, err := cratectl(operator, "--method", "POST", "--path", "/api/v1/credentials", "--idempotency-key", "issue-writer-1",
		"--body-file", secret("issue-writer-again.json", request("ci-publisher", "writer", "CI publisher")), "--token-output", filepath.Join(private, "writer-replay.token"))
	writerID, _ := replay["id"].(string)
	if err != nil || replay["token"] != nil || !store.ValidCredentialID(writerID) {
		t.Fatal("replayed issue", replay, err)
	}
	if _, err := os.Stat(filepath.Join(private, "writer-replay.token")); err == nil {
		t.Fatal("a replay wrote a token")
	}
	if _, err := cratectl(operator, "--method", "POST", "--path", "/api/v1/credentials", "--idempotency-key", "issue-printed",
		"--body-file", secret("issue-printed.json", request("printed", "reader", ""))); err == nil {
		t.Fatal("the CLI issued a credential without a token output")
	}
	issued := call("POST", "/api/v1/credentials", operator, []byte(request("ci-reader", "reader", "CI reader")), "issue-reader-1")
	var readerIssue struct{ ID, Token string }
	if issued.Code != 201 || json.Unmarshal(issued.Body.Bytes(), &readerIssue) != nil || readerIssue.Token == "" || issued.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("issue reader", issued.Code, issued.Header())
	}
	reader := readerIssue.Token
	tokens = append(tokens, reader)
	for label, w := range map[string]*httptest.ResponseRecorder{
		"actor":       call("POST", "/api/v1/credentials", operator, []byte(request("Bad Actor", "reader", "")), "issue-bad-1"),
		"role":        call("POST", "/api/v1/credentials", operator, []byte(request("worker-x", "worker", "")), "issue-bad-2"),
		"expiry":      call("POST", "/api/v1/credentials", operator, []byte(strings.Replace(request("late", "reader", ""), expires, time.Now().Add(500*24*time.Hour).UTC().Format(time.RFC3339), 1)), "issue-bad-3"),
		"no key":      call("POST", "/api/v1/credentials", operator, []byte(request("nokey", "reader", "")), ""),
		"description": call("POST", "/api/v1/credentials", operator, []byte(request("ctl", "reader", `a\u0007b`)), "issue-bad-4"),
	} {
		if w.Code != 400 {
			t.Error("invalid issue", label, w.Code, w.Body.String())
		}
	}

	// Only admins administer credentials; listings never carry a token.
	for _, token := range []string{writer, reader} {
		if w := call("GET", "/api/v1/credentials", token, nil, ""); w.Code != 403 {
			t.Fatal("a non-admin listed credentials", w.Code)
		}
		if w := call("POST", "/api/v1/credentials", token, []byte(request("escalate", "admin", "")), "escalate-1"); w.Code != 403 {
			t.Fatal("a non-admin issued a credential", w.Code)
		}
	}
	listing, err := cratectl(operator, "--path", "/api/v1/credentials?limit=2")
	page, _ := listing["credentials"].([]any)
	if err != nil || len(page) != 2 || listing["next"] == nil {
		t.Fatal("first page", listing, err)
	}
	listing, err = cratectl(operator, "--path", "/api/v1/credentials?limit=2&after="+listing["next"].(string))
	if more, _ := listing["credentials"].([]any); err != nil || len(more) != 1 || listing["next"] != nil {
		t.Fatal("second page", listing, err)
	}
	all := call("GET", "/api/v1/credentials", operator, nil, "")
	var listed struct{ Credentials []store.Credential }
	if all.Code != 200 || json.Unmarshal(all.Body.Bytes(), &listed) != nil || len(listed.Credentials) != 3 || strings.Contains(all.Body.String(), `"token"`) ||
		strings.Contains(all.Body.String(), crypt.Digest([]byte(writer))) {
		t.Fatal("listing", all.Body.String())
	}
	byActor := map[string]store.Credential{}
	for _, c := range listed.Credentials {
		byActor[c.Actor] = c
	}
	if c := byActor["ci-publisher"]; c.ID != writerID || c.Role != "writer" || c.Description != "CI publisher" || c.CreatedBy == nil || *c.CreatedBy != "operator" || c.Revoked {
		t.Fatal("writer record", c)
	}
	if c := byActor["operator"]; c.Role != "admin" || c.CreatedBy != nil {
		t.Fatal("a provisioned credential", c)
	}

	// The issued credentials work with the stock client.
	model := filepath.Join(private, "model")
	if err := os.MkdirAll(model, 0o700); err != nil || os.WriteFile(filepath.Join(model, "config.json"), []byte(`{"layers":2}`+"\n"), 0o600) != nil {
		t.Fatal(err)
	}
	if out, err := hf(writer, "repos", "create", "demo/tiny", "--repo-type", "model"); err != nil {
		t.Fatal("writer create", err, out)
	}
	if out, err := hf(writer, "upload", "demo/tiny", model, "."); err != nil {
		t.Fatal("writer upload", err, out)
	}
	if out, err := hf(reader, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl1")); err != nil {
		t.Fatal("reader download", err, out)
	}
	// A transfer grant issued before revocation dies with its credential.
	object := hfBytes(3, 2048)
	batch := call("POST", "/huggingface/"+repo+"/demo/tiny.git/info/lfs/objects/batch", writer,
		[]byte(`{"operation":"upload","transfers":["basic"],"objects":[{"oid":"`+crypt.Digest(object)+`","size":2048}]}`), "")
	var actions struct {
		Objects []struct {
			Actions map[string]struct{ Href string }
		}
	}
	if batch.Code != 200 || json.Unmarshal(batch.Body.Bytes(), &actions) != nil || len(actions.Objects) != 1 {
		t.Fatal("batch", batch.Code, batch.Body.String())
	}
	grant := strings.TrimPrefix(actions.Objects[0].Actions["upload"].Href, server.URL)

	// Revoke the writer with the CLI; it takes effect on the next request.
	if body, err := cratectl(operator, "--method", "POST", "--path", "/api/v1/credentials/"+writerID+"/revoke", "--idempotency-key", "revoke-writer-1",
		"--body-file", secret("revoke.json", `{}`)); err != nil || body["state"] != "revoked" || body["actor"] != "ci-publisher" {
		t.Fatal("revoke writer", body, err)
	}
	if code := whoami(writer); code != 401 {
		t.Fatal("a revoked credential authenticated", code)
	}
	if out, err := hf(writer, "upload", "demo/tiny", model, "."); err == nil {
		t.Fatal("a revoked credential uploaded", out)
	}
	if w := call("PUT", grant, "", object, ""); w.Code != 401 && w.Code != 403 {
		t.Fatal("a revoked credential's grant was redeemed", w.Code, w.Body.String())
	}
	if _, err := s.DB.HFObject(ctx, admin, repo, "model", "demo/tiny", crypt.Digest(object)); err == nil {
		t.Fatal("a revoked credential's grant stored an object")
	}
	if w := call("POST", "/api/v1/credentials/"+writerID+"/revoke", operator, []byte(`{}`), "revoke-writer-2"); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"revoked"`) {
		t.Fatal("revoking again", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/v1/credentials/ctk_"+strings.Repeat("0", 32)+"/revoke", operator, []byte(`{}`), "revoke-missing"); w.Code != 404 {
		t.Fatal("revoking an absent credential", w.Code)
	}
	if out, err := hf(reader, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl2")); err != nil {
		t.Fatal("another credential stopped working", err, out)
	}

	// Rotation with a grace period keeps the old token until then; without
	// one it stops the old token at once. Both replacements work.
	rotatedFile := filepath.Join(private, "reader-2.token")
	rotated, err := cratectl(operator, "--method", "POST", "--path", "/api/v1/credentials/"+readerIssue.ID+"/rotate", "--idempotency-key", "rotate-reader-1",
		"--body-file", secret("rotate.json", `{"expires_at":"`+expires+`","grace_seconds":3600}`), "--token-output", rotatedFile)
	replaced, _ := rotated["replaced"].(map[string]any)
	if err != nil || replaced["state"] != "expiring" || rotated["actor"] != "ci-reader" || rotated["role"] != "reader" {
		t.Fatal("rotate with grace", rotated, err)
	}
	reader2 := readToken(rotatedFile)
	reader2ID, _ := rotated["id"].(string)
	tokens = append(tokens, reader2)
	for _, token := range []string{reader, reader2} {
		if out, err := hf(token, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl-"+strconv.Itoa(runs))); err != nil {
			t.Fatal("download during the grace period", err, out)
		}
	}
	rotateNow := call("POST", "/api/v1/credentials/"+reader2ID+"/rotate", operator, []byte(`{"expires_at":"`+expires+`"}`), "rotate-reader-2")
	var now struct {
		ID, Token string
		Replaced  struct{ State string }
	}
	if rotateNow.Code != 201 || json.Unmarshal(rotateNow.Body.Bytes(), &now) != nil || now.Replaced.State != "revoked" || now.Token == "" {
		t.Fatal("rotate at once", rotateNow.Code, rotateNow.Body.String())
	}
	tokens = append(tokens, now.Token)
	if out, err := hf(reader2, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl3")); err == nil {
		t.Fatal("a rotated-out token downloaded", out)
	}
	if out, err := hf(now.Token, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl4")); err != nil {
		t.Fatal("the replacement token", err, out)
	}
	// A revocation with a grace period only shortens the expiry: the
	// credential keeps working until then and is not yet marked revoked.
	graceRevoke := call("POST", "/api/v1/credentials/"+now.ID+"/revoke", operator, []byte(`{"grace_seconds":3600}`), "revoke-reader-grace")
	var expiring struct {
		State   string
		Expires time.Time `json:"expires_at"`
	}
	if graceRevoke.Code != 200 || json.Unmarshal(graceRevoke.Body.Bytes(), &expiring) != nil || expiring.State != "expiring" ||
		expiring.Expires.Before(time.Now().Add(50*time.Minute)) || expiring.Expires.After(time.Now().Add(61*time.Minute)) {
		t.Fatal("revoke with grace", graceRevoke.Code, graceRevoke.Body.String())
	}
	if out, err := hf(now.Token, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl4g")); err != nil {
		t.Fatal("a credential in its grace period stopped working", err, out)
	}

	// A non-admin credential cannot administer credentials by claiming the
	// admin role: the transaction's identity recheck refuses it, and the
	// database functions also require an admin credential.
	readerIdentity, err := s.DB.Authenticate(ctx, now.Token)
	if err != nil || readerIdentity.Role != "reader" {
		t.Fatal("reader identity", readerIdentity.Role, err)
	}
	readerIdentity.Role = "admin"
	if _, _, err := s.DB.Credentials(ctx, readerIdentity, "", 10); !errors.Is(err, store.ErrUnauthenticated) && !errors.Is(err, store.ErrDenied) {
		t.Fatal("a reader listed credentials by claiming admin", err)
	}
	if _, _, err := s.DB.IssueCredential(ctx, readerIdentity, "spoofed-issue-1", crypt.Digest([]byte("spoofed")),
		store.CredentialRequest{Actor: "spoofed", Role: "admin", Expires: time.Now().Add(time.Hour)}); !errors.Is(err, store.ErrUnauthenticated) && !errors.Is(err, store.ErrDenied) {
		t.Fatal("a reader issued a credential by claiming admin", err)
	}
	// The database functions refuse a reader's hash on their own, even to a
	// runtime connection that bypasses the store's checks.
	runtime, err := pgx.Connect(ctx, database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(ctx)
	absent := "ctk_" + strings.Repeat("0", 32)
	for label, query := range map[string]string{
		"list":   `SELECT count(*) FROM cratectl.credentials_list($1,'',10)`,
		"issue":  `SELECT count(*) FROM cratectl.credential_issue($1,'` + crypt.Digest([]byte("direct")) + `','direct','admin',clock_timestamp()+interval '1 hour','')`,
		"revoke": `SELECT count(*) FROM cratectl.credential_revoke($1,'` + absent + `',clock_timestamp())`,
		"rotate": `SELECT count(*) FROM cratectl.credential_rotate($1,'` + absent + `','` + crypt.Digest([]byte("direct-rotate")) + `',clock_timestamp()+interval '1 hour',clock_timestamp())`,
	} {
		tx, err := runtime.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if _, err = tx.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, readerIdentity.Tenant); err == nil {
			err = tx.QueryRow(ctx, query, readerIdentity.CredentialHash).Scan(&n)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatal("a reader's hash administered credentials directly", label, n, err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if w := call("POST", "/api/v1/credentials/"+writerID+"/rotate", operator, []byte(`{"expires_at":"`+expires+`"}`), "rotate-revoked"); w.Code != 404 {
		t.Fatal("rotating a revoked credential", w.Code, w.Body.String())
	}

	// The tenant cannot lock itself out: its only admin cannot revoke itself,
	// at once or later. With a second admin, the first can be retired.
	operatorID := byActor["operator"].ID
	for label, w := range map[string]*httptest.ResponseRecorder{
		"at once":     call("POST", "/api/v1/credentials/"+operatorID+"/revoke", operator, []byte(`{}`), "self-revoke-1"),
		"after grace": call("POST", "/api/v1/credentials/"+operatorID+"/revoke", operator, []byte(`{"grace_seconds":60}`), "self-revoke-2"),
	} {
		if w.Code != 409 {
			t.Fatal("the last admin revoked itself", label, w.Code, w.Body.String())
		}
	}
	second := call("POST", "/api/v1/credentials", operator, []byte(request("ops-two", "admin", "second admin")), "issue-admin-2")
	var opsTwo struct{ ID, Token string }
	if second.Code != 201 || json.Unmarshal(second.Body.Bytes(), &opsTwo) != nil {
		t.Fatal("second admin", second.Code)
	}
	tokens = append(tokens, opsTwo.Token)
	if w := call("POST", "/api/v1/credentials/"+opsTwo.ID+"/revoke", opsTwo.Token, []byte(`{}`), "self-revoke-3"); w.Code != 409 {
		t.Fatal("an admin revoked itself at once", w.Code)
	}
	if w := call("POST", "/api/v1/credentials/"+operatorID+"/revoke", opsTwo.Token, []byte(`{}`), "retire-operator"); w.Code != 200 {
		t.Fatal("retire the first admin", w.Code, w.Body.String())
	}
	if code := whoami(operator); code != 401 {
		t.Fatal("a retired admin authenticated", code)
	}

	// Another tenant sees and changes none of this tenant's credentials.
	otherToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, database.OwnerDSN, "cred-other", "operator", "admin", otherToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tokens = append(tokens, otherToken)
	otherList := call("GET", "/api/v1/credentials", otherToken, nil, "")
	if otherList.Code != 200 || strings.Contains(otherList.Body.String(), "ci-reader") || strings.Count(otherList.Body.String(), `"id"`) != 1 {
		t.Fatal("another tenant's listing", otherList.Body.String())
	}
	if w := call("POST", "/api/v1/credentials/"+now.ID+"/revoke", otherToken, []byte(`{}`), "cross-tenant"); w.Code != 404 {
		t.Fatal("another tenant revoked a credential", w.Code)
	}
	if out, err := hf(now.Token, "download", "demo/tiny", "config.json", "--local-dir", filepath.Join(private, "dl5")); err != nil {
		t.Fatal("a cross-tenant attempt changed a credential", err, out)
	}

	// A second server over the same database sees the same state.
	db2, err := store.Open(ctx, database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Pool.Close()
	b2, err := blob.New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	restarted := New(db2, b2, "")
	for token, want := range map[string]int{writer: 401, operator: 401, reader2: 401, now.Token: 200, opsTwo.Token: 200} {
		r := httptest.NewRequest("GET", "/api/v1/session", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		restarted.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal("credential state on another server", w.Code, want)
		}
	}

	// Each change is journaled; no token reaches the journal, the replay
	// records or any printed output.
	var kinds []string
	rows, err := owner.Query(ctx, `SELECT payload::jsonb->>'kind' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind' LIKE 'identity.%' ORDER BY sequence`, admin.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	kinds, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || strings.Join(kinds, ",") != "identity.provisioned,identity.issued,identity.issued,identity.revoked,identity.revoked,identity.rotated,identity.rotated,identity.revoked,identity.issued,identity.revoked" {
		t.Fatal("journaled credential changes", kinds, err)
	}
	var journal, replays string
	if err := owner.QueryRow(ctx, `SELECT COALESCE(string_agg(payload,''),'') FROM cratectl.events`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT COALESCE(string_agg(convert_from(response,'UTF8'),''),'') FROM cratectl.mutations`).Scan(&replays); err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		for label, text := range map[string]string{"journal": journal, "replay records": replays} {
			if strings.Contains(text, token) || strings.Contains(text, crypt.Digest([]byte(token))) {
				t.Fatal("a token or its hash reached the", label)
			}
		}
	}
	printed := outputs.String()
	for _, token := range tokens[1:] {
		if token == reader || token == now.Token || token == opsTwo.Token {
			continue // returned once in an API response body by design
		}
		if strings.Contains(printed, token) {
			t.Fatal("the CLI printed a token")
		}
	}
}

// A deployment loses the one-time response after the rotation commits.
// It can still identify and revoke the unclaimed credential after restart,
// stage a fresh private configuration and verify it before ending grace.
func TestCredentialRotationLostResponseRecoversAfterDaemonRestart(t *testing.T) {
	const endpoint = "/api/v1/credentials"
	const actor = "handoff-reader"
	const repo = "handoff-files"
	const path = "/r/" + repo + "/version.txt"
	f := newReclaimProcesses(t, "credential-handoff")
	daemon := f.serveTLS("issue")
	if code, _ := f.request("POST", "/api/v1/repositories", "create-handoff-files", store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create repository")
	}
	value := []byte("owned handoff payload\n")
	if code, _ := f.hosted("PUT", path, value); code != 201 {
		t.Fatal("publish", code)
	}
	file := func(name string, data []byte) string {
		t.Helper()
		target := filepath.Join(f.private, name)
		if err := configfile.WriteNewPrivate(target, data); err != nil {
			t.Fatal(err)
		}
		return target
	}
	cli := func(args ...string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, f.cli, args...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private
		return cmd.CombinedOutput()
	}
	expiry := time.Now().UTC().Add(12 * time.Hour).Format(time.RFC3339)
	issueBody := []byte(`{"actor":"handoff-reader","role":"reader","description":"Deployment","expires_at":"` + expiry + `"}`)
	issueFile := file("issue.json", issueBody)
	mutate := func(route, key, body, target string, fresh bool) string {
		t.Helper()
		raw, err := cli("--url", f.url(), "--ca-file", f.ca, "--token-file", f.adminFile, "--method", "POST", "--path", route, "--idempotency-key", key, "--body-file", body, "--token-output", target)
		var response struct{ ID, Actor, Role, Token string }
		if err != nil || json.Unmarshal(raw, &response) != nil || response.Actor != actor || response.Role != "reader" || !store.ValidCredentialID(response.ID) {
			t.Fatal("credential metadata", key, err)
		}
		info, statErr := os.Lstat(target)
		if fresh {
			if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() == 0 || response.Token != "written to --token-output" {
				t.Fatal("private credential handoff", key, statErr)
			}
			if bytes.Contains(raw, bytes.TrimSpace(mustRead(t, target))) {
				t.Fatal("CLI printed a credential")
			}
		} else if !os.IsNotExist(statErr) || response.Token != "" {
			t.Fatal("credential replay created another token", key)
		}
		return response.ID
	}
	readerConfig := func(name, token string) string {
		t.Helper()
		data, err := json.Marshal(configfile.Client{Version: 1, URL: f.url(), TokenFile: token, CAFile: f.ca})
		if err != nil {
			t.Fatal(err)
		}
		return file(name, data)
	}
	read := func(config string, want int) {
		t.Helper()
		raw, err := cli("--config", config, "--path", "/api/v1/repositories")
		if want == 200 && (err != nil || !bytes.Contains(raw, []byte(repo))) || want == 401 && (err == nil || !bytes.Contains(raw, []byte("HTTP 401"))) {
			t.Fatal("CLI read", want, err)
		}
		// Also read the hosted package independently using the configured file.
		var c configfile.Client
		if err := configfile.Read(config, &c); err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), "GET", c.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(mustRead(t, c.TokenFile))))
		resp, err := f.client(15 * time.Second).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if err != nil || resp.StatusCode != want || want == 200 && !bytes.Equal(body, value) {
			t.Fatal("download", resp.StatusCode, want, err)
		}
	}
	original := filepath.Join(f.private, "original.token")
	oldID := mutate(endpoint, "initial-issue", issueFile, original, true)
	live := readerConfig("live.json", original)
	read(live, 200)
	rotateBody := []byte(`{"expires_at":"` + expiry + `","grace_seconds":3600}`)
	route := endpoint + "/" + oldID + "/rotate"
	const key = "rotate-before-restart"
	req, err := http.NewRequestWithContext(t.Context(), "POST", f.url()+route, bytes.NewReader(rotateBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.admin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	resp, err := f.client(15 * time.Second).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	// Discard the body without reading or persisting the one-time token.
	resp.Body.Close()
	if resp.StatusCode != 201 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("rotate", resp.StatusCode)
	}
	stopProcess(t, daemon)
	second := f.serveTLS("recover")
	read(live, 200)
	body := file("rotate.json", rotateBody)
	lost := filepath.Join(f.private, "lost.token")
	missingID := mutate(route, key, body, lost, false)
	if missingID == oldID || mutate(route, key, body, lost, false) != missingID {
		t.Fatal("lost response replay changed identity")
	}
	revoke := func(id string) {
		t.Helper()
		if code, _ := f.request("POST", endpoint+"/"+id+"/revoke", "revoke-"+id, map[string]int{"grace_seconds": 0}); code != 0 {
			t.Fatal("revoke")
		}
	}
	revoke(missingID)
	replacement := filepath.Join(f.private, "replacement.token")
	newID := mutate(endpoint, "replacement-issue", issueFile, replacement, true)
	if newID == oldID || newID == missingID {
		t.Fatal("replacement not distinct")
	}
	stage := readerConfig("next.json", replacement)
	read(stage, 200)
	if err := os.Rename(stage, live); err != nil {
		t.Fatal(err)
	}
	read(live, 200)
	revoke(oldID)
	old := readerConfig("old.json", original)
	read(old, 401)
	stopProcess(t, second)
	f.serveTLS("confirm")
	read(live, 200)
	read(old, 401)
	if mutate(route, key, body, lost, false) != missingID {
		t.Fatal("late replay changed identity")
	}
	code, raw := f.request("GET", endpoint+"?limit=100", "", nil)
	var listing struct{ Credentials []store.Credential }
	if code != 0 || json.Unmarshal(raw, &listing) != nil {
		t.Fatal("credential listing")
	}
	expected := map[string]bool{oldID: true, missingID: true, newID: false}
	for _, item := range listing.Credentials {
		if item.Actor != actor {
			continue
		}
		if revoked, ok := expected[item.ID]; !ok || revoked != item.Revoked || item.Role != "reader" {
			t.Fatal("unexpected credential history")
		}
		delete(expected, item.ID)
	}
	if len(expected) != 0 {
		t.Fatal("incomplete credential history")
	}
}
