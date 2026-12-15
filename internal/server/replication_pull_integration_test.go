//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock curl publishes generic files to a source tenant and reads them back
// from a read-only replica in another tenant with the same repository name.
// Each run resumes from its committed cursor. Copies verify against the
// feed's digest and size, and a second run changes nothing. A denial, a
// deletion and a restore at the source reach the replica. A replica never
// overwrites a path it holds with other bytes, but records the conflict.
// A retain replica keeps copies the source deleted, but not denied ones.
// A revoked source credential and a replica configured to read its own feed
// fail without changing what the replica serves.
func TestReplicationPullsGenericRepositoriesWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	// The source can serve other bytes of the same length for one path.
	var tamper atomic.Pointer[string]
	var disorder atomic.Bool
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if disorder.Load() && strings.HasSuffix(r.URL.Path, "/replication/entries") {
			recorded := httptest.NewRecorder()
			s.ServeHTTP(recorded, r)
			var page map[string]any
			if json.Unmarshal(recorded.Body.Bytes(), &page) == nil {
				entries, _ := page["entries"].([]any)
				for a, b := 0, len(entries)-1; a < b; a, b = a+1, b-1 {
					entries[a], entries[b] = entries[b], entries[a]
				}
			}
			raw, _ := json.Marshal(page)
			_, _ = w.Write(raw)
			return
		}
		if p := tamper.Load(); p != nil && strings.HasSuffix(r.URL.Path, "/replication/content") && r.URL.Query().Get("path") == *p {
			recorded := httptest.NewRecorder()
			s.ServeHTTP(recorded, r)
			body := bytes.ToUpper(recorded.Body.Bytes())
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(recorded.Code)
			_, _ = w.Write(body)
			return
		}
		s.ServeHTTP(w, r)
	})}}
	// The replica tenant pulls with a reader credential of the source tenant.
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	feedReader := provision(admin.Tenant, "replication-reader", "reader")
	replicaAdmin := provision("replica-site", "operator", "admin")
	// Every server setting is written before the server starts.
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	s.UpstreamCredentials["replica-site/source-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: base + "/api/v1/repositories/"}
	s.UpstreamCredentials["replica-site/own-feed"] = UpstreamCredential{Value: replicaAdmin, AllowedURL: base + "/api/v1/repositories/"}
	server.Start()
	defer server.Close()

	replicaIdentity, err := s.DB.Authenticate(ctx, replicaAdmin)
	if err != nil {
		t.Fatal(err)
	}
	const repo = "releases"
	feed := func(name string) upstream.Config {
		return upstream.Config{URL: server.URL + "/api/v1/repositories/" + name + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "source-feed"}
	}
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, s, replicaIdentity,
		store.Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(repo), IntervalSeconds: 300, Deletion: "mirror"}}},
		store.Repository{Name: "kept", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(repo), IntervalSeconds: 300, BytesPerSecond: 64 << 10, Deletion: "retain"}}})

	private := t.TempDir()
	headers := map[string]string{}
	for name, token := range map[string]string{"source": owner, "replica": replicaAdmin} {
		headers[name] = filepath.Join(private, name+".header")
		if err := os.WriteFile(headers[name], []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(who string, args ...string) (int, []byte) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, append([]string{"--silent", "--show-error", "--noproxy", "*", "--max-time", "30", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + headers[who]}, args...)...)
		cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, private, &out, os.Stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("curl failed", args, err)
		}
		body := out.Bytes()
		n := bytes.LastIndexByte(body, '\n')
		code, err := strconv.Atoi(string(body[n+1:]))
		if err != nil {
			t.Fatal("curl status", string(body[n+1:]))
		}
		return code, body[:n]
	}
	version, _ := exec.Command(curl, "--version").Output()
	t.Logf("stock %s", strings.SplitN(string(version), "\n", 2)[0])
	files := map[string][]byte{}
	publish := func(path string, body []byte) {
		t.Helper()
		file := filepath.Join(private, "upload.bin")
		if err := os.WriteFile(file, body, 0600); err != nil {
			t.Fatal(err)
		}
		if code, raw := run("source", "--upload-file", file, server.URL+"/r/"+repo+"/"+path); code != 201 {
			t.Fatal("publish", path, code, string(raw))
		}
		files[path] = body
	}
	for n, name := range []string{"app/1.0/app.tar", "app/2.0/app.tar", "lib/1.0/lib.tar", "tool/1.0/tool.tar", "web/1.0/web.zip"} {
		publish(name, bytes.Repeat([]byte(name+"\n"), 2000+n*500))
	}
	type result struct {
		Generation int64          `json:"generation"`
		Complete   bool           `json:"complete"`
		Cursor     string         `json:"cursor"`
		Outcomes   map[string]int `json:"outcomes"`
		Bytes      int64          `json:"bytes"`
		Failure    string         `json:"failure"`
	}
	replicateWith := func(name, query string) result {
		t.Helper()
		code, raw := run("replica", "--request", "POST", server.URL+"/api/v1/repositories/"+name+"/replication/run"+query)
		var out result
		if code != 200 || json.Unmarshal(raw, &out) != nil {
			t.Fatal("replication run", name, code, string(raw))
		}
		return out
	}
	replicate := func(name string) result { return replicateWith(name, "") }
	read := func(name, path string) (int, []byte) {
		t.Helper()
		return run("replica", server.URL+"/r/"+name+"/"+path)
	}
	same := func(name string, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if code, body := read(name, p); code != 200 || !bytes.Equal(body, files[p]) {
				t.Fatal("replica bytes", name, p, code, len(body))
			}
		}
	}

	// A feed page out of path order is refused.
	disorder.Store(true)
	if failed := replicate(repo); failed.Failure != "upstream_metadata_invalid" || len(failed.Outcomes) != 0 {
		t.Fatal("disordered feed page", failed)
	}
	disorder.Store(false)

	// Bytes that do not match the feed's digest never commit.
	forged := "app/1.0/app.tar"
	tamper.Store(&forged)
	if failed := replicate(repo); failed.Failure != "upstream_integrity_failure" || failed.Outcomes["copied"] != 0 {
		t.Fatal("forged bytes", failed)
	}
	if code, _ := read(repo, forged); code != 404 {
		t.Fatal("forged bytes were served", code)
	}
	tamper.Store(nil)

	// A run is refused while another holds the replica's lease.
	owners, err := pgx.Connect(ctx, database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owners.Close(ctx)
	if _, err := owners.Exec(ctx, `UPDATE cratectl.replication_state SET lease_token=repeat('x',40),lease_until=now()+interval '1 minute' WHERE tenant='replica-site' AND repository=$1`, repo); err != nil {
		t.Fatal(err)
	}
	if code, raw := run("replica", "--request", "POST", server.URL+"/api/v1/repositories/"+repo+"/replication/run"); code != 409 || !strings.Contains(string(raw), "replication_running") {
		t.Fatal("concurrent run", code, string(raw))
	}
	if _, err := owners.Exec(ctx, `UPDATE cratectl.replication_state SET lease_token='',lease_until='epoch' WHERE tenant='replica-site' AND repository=$1`, repo); err != nil {
		t.Fatal(err)
	}

	// Two pages of two entries per run: the first run stops after its pages
	// and the next resumes from the committed cursor.
	for _, query := range []string{"?pages=0", "?pages=21", "?page_size=501", "?cursor=x"} {
		if code, _ := run("replica", "--request", "POST", server.URL+"/api/v1/repositories/"+repo+"/replication/run"+query); code != 400 {
			t.Fatal("invalid run bounds accepted", query, code)
		}
	}
	first := replicateWith(repo, "?pages=2&page_size=2")
	if first.Complete || first.Cursor != "tool/1.0/tool.tar" || first.Outcomes["copied"] != 4 || first.Failure != "" {
		t.Fatal("first bounded run", first)
	}
	second := replicateWith(repo, "?pages=2&page_size=2")
	if !second.Complete || second.Generation != first.Generation || second.Outcomes["copied"] != 1 || second.Failure != "" {
		t.Fatal("resumed run", second)
	}
	same(repo, "app/1.0/app.tar", "app/2.0/app.tar", "lib/1.0/lib.tar", "tool/1.0/tool.tar", "web/1.0/web.zip")
	if again := replicate(repo); !again.Complete || again.Generation != first.Generation+1 || again.Outcomes["unchanged"] != 5 || again.Bytes != 0 {
		t.Fatal("second pass changed something", again)
	}
	if code, raw := run("replica", "--upload-file", filepath.Join(private, "upload.bin"), server.URL+"/r/"+repo+"/local.txt"); code != 405 {
		t.Fatal("local write to the replica", code, string(raw))
	}
	start := time.Now()
	kept := replicate("kept")
	paced := time.Duration(float64(kept.Bytes) / float64(64<<10) * 0.9 * float64(time.Second))
	if !kept.Complete || kept.Outcomes["copied"] != 5 || kept.Bytes < 200000 || time.Since(start) < paced {
		t.Fatal("rate-limited retain replica", kept, time.Since(start), paced)
	}

	// Source policy and lifecycle reach the replicas.
	decide := func(path, decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, repo, path, crypt.Digest(files[path]), decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	lifecycle := func(path, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, admin, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		api := lifecycleHTTP(t, s, owner)
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: path, Digest: crypt.Digest(files[path]),
			Action: action, ExpectedRevision: state.Revision, Reason: "Owned replication lifecycle proof"}, "replication-"+action+"-"+strconv.FormatInt(state.Revision, 10)); w.Code != 200 {
			t.Fatal(action, w.Code, w.Body.String())
		}
	}
	decide("lib/1.0/lib.tar", "denied")
	lifecycle("tool/1.0/tool.tar", "delete")
	if pass := replicate(repo); !pass.Complete || pass.Outcomes["withdrawn"] != 2 {
		t.Fatal("withdrawal pass", pass)
	}
	for _, p := range []string{"lib/1.0/lib.tar", "tool/1.0/tool.tar"} {
		if code, _ := read(repo, p); code == 200 {
			t.Fatal("replica still serves a withdrawn path", p)
		}
	}
	if pass := replicate("kept"); pass.Outcomes["withdrawn"] != 1 || pass.Outcomes["retained"] != 1 {
		t.Fatal("retain replica", pass)
	}
	same("kept", "tool/1.0/tool.tar")
	if code, _ := read("kept", "lib/1.0/lib.tar"); code == 200 {
		t.Fatal("retain replica kept a denied path")
	}
	decide("lib/1.0/lib.tar", "allowed")
	lifecycle("tool/1.0/tool.tar", "restore")
	if pass := replicate(repo); pass.Outcomes["restored"] != 2 {
		t.Fatal("restoration pass", pass)
	}
	same(repo, "lib/1.0/lib.tar", "tool/1.0/tool.tar")

	// An administrator's deletion on the replica is kept, not undone.
	replicaState, err := s.DB.ArtifactState(ctx, replicaIdentity, repo, "app/1.0/app.tar")
	if err != nil {
		t.Fatal(err)
	}
	if w := lifecycleHTTP(t, s, replicaAdmin)("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", store.ArtifactStateRequest{Path: "app/1.0/app.tar",
		Digest: crypt.Digest(files["app/1.0/app.tar"]), Action: "delete", ExpectedRevision: replicaState.Revision, Reason: "Replica administrator removed this copy"}, "replica-admin-delete"); w.Code != 200 {
		t.Fatal("replica administrator delete", w.Code, w.Body.String())
	}
	if pass := replicate(repo); pass.Outcomes["retained"] != 1 || pass.Outcomes["restored"] != 0 {
		t.Fatal("replication undid an administrator's deletion", pass)
	}
	if code, _ := read(repo, "app/1.0/app.tar"); code == 200 {
		t.Fatal("deleted replica copy served")
	}

	// A replica holding other bytes at a path records a conflict and keeps
	// its copy.
	if _, err := owners.Exec(ctx, `UPDATE cratectl.artifacts SET digest=$1 WHERE tenant='replica-site' AND repository=$2 AND path='web/1.0/web.zip'`, crypt.Digest([]byte("other")), repo); err != nil {
		t.Fatal(err)
	}
	if pass := replicate(repo); pass.Outcomes["conflict"] != 1 || !pass.Complete {
		t.Fatal("conflict pass", pass)
	}
	code, raw := run("replica", server.URL+"/api/v1/repositories/"+repo+"/replication/status")
	var status struct {
		Status    store.ReplicationStatus     `json:"status"`
		Conflicts []store.ReplicationConflict `json:"conflicts"`
	}
	if code != 200 || json.Unmarshal(raw, &status) != nil || status.Status.Conflicts != 1 || len(status.Conflicts) != 1 ||
		status.Conflicts[0].Path != "web/1.0/web.zip" || status.Conflicts[0].SourceDigest != crypt.Digest(files["web/1.0/web.zip"]) ||
		status.Status.EntriesCopied != 5 || status.Status.LastCompleteAt == nil {
		t.Fatal("replica status", code, string(raw))
	}

	// A revoked source credential fails the run; the replica still serves.
	if err := store.Revoke(ctx, database.OwnerDSN, feedReader); err != nil {
		t.Fatal(err)
	}
	if failed := replicate(repo); failed.Failure != "upstream_rejected_request" || failed.Complete {
		t.Fatal("run with a revoked source credential", failed)
	}
	same(repo, "app/2.0/app.tar", "lib/1.0/lib.tar")
	if code, raw := run("replica", server.URL+"/api/v1/repositories/"+repo+"/replication/status"); code != 200 || !strings.Contains(string(raw), `"last_error":"upstream_rejected_request"`) {
		t.Fatal("failure status", code, string(raw))
	}

	// A replica that reads its own feed is a loop.
	self := feed("self")
	self.CredentialRef = "own-feed"
	mavenRepositories(t, s, replicaIdentity, store.Repository{Name: "self", Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: self, IntervalSeconds: 300, Deletion: "mirror"}}})
	if loop := replicate("self"); loop.Failure != "replication_loop" {
		t.Fatal("self-replication", loop)
	}
	// A reader cannot run a pass.
	reader := provision("replica-site", "replica-reader", "reader")
	readerHeader := filepath.Join(private, "reader.header")
	if err := os.WriteFile(readerHeader, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	headers["reader"] = readerHeader
	writer := provision("replica-site", "replica-writer", "writer")
	headers["writer"] = filepath.Join(private, "writer.header")
	if err := os.WriteFile(headers["writer"], []byte("Authorization: Bearer "+writer+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"reader", "writer"} {
		if code, _ := run(who, "--request", "POST", server.URL+"/api/v1/repositories/"+repo+"/replication/run"); code != 403 {
			t.Fatal("a non-administrator ran a replication pass", who, code)
		}
	}
}
