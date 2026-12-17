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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
)

// Physical collection of retired content (ADR 0156). A purge preview lists
// generic files retired for longer than the requested age that no hold
// protects; applying it marks them purged, after which restore is refused
// with 410 and the coordinate stays closed. CAS reclamation then removes a
// purged file's bytes when nothing else names them, and keeps bytes that a
// live path in another repository names; stock curl still downloads that
// path with exact bytes.
func TestPurgeLetsCASReclamationRemoveRetiredBytes(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	s, d, token, i := schemaServer(t)
	ctx := context.Background()
	api := lifecycleHTTP(t, s, token)
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	for _, repo := range []string{"purge-files", "purge-other"} {
		if w := api("POST", "/api/v1/repositories", map[string]string{"name": repo, "format": "generic"}, "create-"+repo); w.Code != 201 {
			t.Fatal("create", repo, w.Code, w.Body.String())
		}
	}
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "purge-images", "format": "oci"}, "create-purge-images"); w.Code != 201 {
		t.Fatal("create oci", w.Code, w.Body.String())
	}
	files := map[string][]byte{
		"app/1.0.tgz": []byte("purged release with bytes of its own"),
		"app/1.1.tgz": []byte("purged release whose bytes another path names"),
		"app/1.2.tgz": []byte("retired release under a hold"),
		"app/1.3.tgz": []byte("recently retired release"),
	}
	for p, body := range files {
		if w := repairBytes(t, s, token, "PUT", "/r/purge-files/"+p, "", body); w.Code != 201 {
			t.Fatal("publish", p, w.Code, w.Body.String())
		}
	}
	if w := repairBytes(t, s, token, "PUT", "/r/purge-other/copy.tgz", "", files["app/1.1.tgz"]); w.Code != 201 {
		t.Fatal("publish copy", w.Code, w.Body.String())
	}
	lifecycle := func(p, action string) int {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, i, "purge-files", p)
		if err != nil {
			t.Fatal(err)
		}
		input := store.ArtifactStateRequest{Path: p, Digest: crypt.Digest(files[p]), Action: action, ExpectedRevision: state.Revision, Reason: "purge journey " + action}
		return api("PUT", "/api/v1/repositories/purge-files/artifacts/lifecycle", input, "purge-"+action+"-"+p).Code
	}
	for p := range files {
		if code := lifecycle(p, "delete"); code != 200 {
			t.Fatal("retire", p, code)
		}
	}
	if code := lifecycle("app/1.2.tgz", "hold"); code != 200 {
		t.Fatal("hold", code)
	}
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant=$1 AND repository='purge-files' AND path<>'app/1.3.tgz'`, i.Tenant); err != nil {
		t.Fatal(err)
	}

	purge := func(token string, body map[string]any, key string) *httptest.ResponseRecorder {
		t.Helper()
		return lifecycleHTTP(t, s, token)("POST", "/api/v1/repositories/purge-files/purges", body, key)
	}
	request := map[string]any{"retired_seconds": 3600, "max_targets": 100, "reason": "Purge long-retired releases", "dry_run": true}
	w := purge(token, request, "")
	var plan store.PurgePlan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	var planned []string
	for _, item := range plan.Items {
		planned = append(planned, item.Path)
	}
	if !slices.Equal(planned, []string{"app/1.0.tgz", "app/1.1.tgz"}) || plan.Skipped["held"] != 1 || plan.Skipped["recent"] != 1 || plan.More {
		t.Fatal("preview selection", w.Body.String())
	}
	for name, bad := range map[string]map[string]any{
		"too young": {"retired_seconds": 60, "max_targets": 100, "reason": "x", "dry_run": true},
		"no reason": {"retired_seconds": 3600, "max_targets": 100, "reason": "", "dry_run": true},
		"too many":  {"retired_seconds": 3600, "max_targets": 1001, "reason": "x", "dry_run": true},
		"unknown":   {"retired_seconds": 3600, "max_targets": 100, "reason": "x", "dry_run": true, "everything": true},
	} {
		if w := purge(token, bad, ""); w.Code != 400 {
			t.Fatal("invalid request accepted", name, w.Code)
		}
	}
	if w := lifecycleHTTP(t, s, token)("POST", "/api/v1/repositories/purge-images/purges", request, ""); w.Code != 400 {
		t.Fatal("an OCI repository was purged", w.Code, w.Body.String())
	}
	reader, _ := crypt.Token()
	if err := store.Provision(ctx, d.OwnerDSN, i.Tenant, "purge-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := purge(reader, request, ""); w.Code != 403 {
		t.Fatal("a reader previewed a purge", w.Code)
	}
	request["dry_run"], request["preview_digest"] = false, strings.Repeat("0", 64)
	if w := purge(token, request, "purge-stale-digest"); w.Code != 409 {
		t.Fatal("a stale preview was applied", w.Code, w.Body.String())
	}
	request["preview_digest"] = plan.Digest
	if w := purge(token, request, "purge-apply-1"); w.Code != 200 || !strings.Contains(w.Body.String(), `"purged":2`) {
		t.Fatal("apply", w.Code, w.Body.String())
	}
	if w := purge(token, request, "purge-apply-1"); w.Code != 200 || w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatal("replayed apply", w.Code, w.Body.String())
	}
	for _, p := range []string{"app/1.0.tgz", "app/1.1.tgz"} {
		if state, err := s.DB.ArtifactState(ctx, i, "purge-files", p); err != nil || !state.Purged || !state.Deleted {
			t.Fatal("purged state", p, state, err)
		}
	}
	if state, err := s.DB.ArtifactState(ctx, i, "purge-files", "app/1.2.tgz"); err != nil || state.Purged {
		t.Fatal("a held retirement was purged", state, err)
	}
	if code := lifecycle("app/1.0.tgz", "restore"); code != 410 {
		t.Fatal("purged content was restored", code)
	}
	if w := repairBytes(t, s, token, "PUT", "/r/purge-files/app/1.0.tgz", "", files["app/1.0.tgz"]); w.Code == 201 {
		t.Fatal("a purged coordinate was republished")
	}
	request["dry_run"], request["preview_digest"] = true, ""
	if w := purge(token, request, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatal("a second preview", w.Code, w.Body.String())
	}

	// CAS reclamation removes only the bytes nothing else names.
	old := time.Now().Add(-48 * time.Hour)
	object := func(body []byte) string {
		t.Helper()
		f, err := s.Blobs.Open(i.Tenant, crypt.Digest(body))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return f.Name()
	}
	objects := map[string]string{}
	for p, body := range files {
		objects[p] = object(body)
		if err := os.Chtimes(objects[p], old, old); err != nil {
			t.Fatal(err)
		}
	}
	w = api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "purge-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
		t.Fatal("inventory", w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	reclaim := map[string]any{"inventory": admitted.Job, "reason": "collect purged bytes", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "")
	var preview casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &preview) != nil || len(preview.Entries) != 1 || preview.Entries[0].Digest != crypt.Digest(files["app/1.0.tgz"]) {
		t.Fatal("reclamation preview", w.Code, w.Body.String())
	}
	reclaim["dry_run"], reclaim["preview_digest"] = false, preview.Digest
	w = api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "purge-reclaim")
	var job struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal("reclamation", w.Code, w.Body.String())
	}
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	if _, err := os.Stat(objects["app/1.0.tgz"]); !os.IsNotExist(err) {
		t.Fatal("purged bytes that nothing else names remain", err)
	}
	for _, p := range []string{"app/1.1.tgz", "app/1.2.tgz", "app/1.3.tgz"} {
		if _, err := os.Stat(objects[p]); err != nil {
			t.Fatal("bytes still named were removed", p, err)
		}
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	header := filepath.Join(t.TempDir(), "auth.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, server.URL+"/r/purge-other/copy.tgz")
	cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
	if err := cmd.Run(); err != nil || !bytes.Equal(out.Bytes(), files["app/1.1.tgz"]) {
		t.Fatal("stock curl download of bytes another path names", err)
	}
}

// A replica's administrator may purge a copy its source withdrew. When the
// source presents the path again, the replica keeps the purged copy retired,
// as for any copy an administrator deleted, and the pass completes.
func TestPurgedReplicaCopyStaysRetiredWhenTheSourcePresentsItAgain(t *testing.T) {
	p, done := newReplicationPair(t, "purge-replica")
	defer done()
	const repo = "purge-replicated"
	p.repositories(repo, "generic")
	ctx := context.Background()
	body := "replicated then purged"
	mavenPut(t, p.s, p.sourceOwner, repo, "release/app.txt", body)
	if got := p.replicate(repo); got["copied"] != 1 {
		t.Fatal("first pass", got)
	}
	p.deny(repo, "release/app.txt", crypt.Digest([]byte(body)))
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	owner, err := pgx.Connect(ctx, p.replicaDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant=$1 AND repository=$2`, p.replica.Tenant, repo); err != nil {
		t.Fatal(err)
	}
	purge := lifecycleHTTP(t, p.rs, p.replicaAdmin)
	request := map[string]any{"retired_seconds": 3600, "max_targets": 10, "reason": "Purge withdrawn copies", "dry_run": true}
	w := purge("POST", "/api/v1/repositories/"+repo+"/purges", request, "")
	var plan store.PurgePlan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Items) != 1 {
		t.Fatal("replica purge preview", w.Code, w.Body.String())
	}
	request["dry_run"], request["preview_digest"] = false, plan.Digest
	if w := purge("POST", "/api/v1/repositories/"+repo+"/purges", request, "replica-purge"); w.Code != 200 {
		t.Fatal("replica purge", w.Code, w.Body.String())
	}
	if err := p.s.DB.Tx(ctx, p.source, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, p.source, repo, "release/app.txt", crypt.Digest([]byte(body)), "allowed")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.replicate(repo); got["retained"] != 1 {
		t.Fatal("pass after the source presents the path again", got)
	}
	if w := mavenHTTP(t, p.rs, p.replicaReader, "GET", "/r/"+repo+"/release/app.txt", ""); w.Code == 200 {
		t.Fatal("the replica serves a purged copy")
	}
}
