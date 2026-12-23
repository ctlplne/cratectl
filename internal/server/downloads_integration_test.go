//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Every transfer of a file from its first byte is counted once, under the
// file's own repository, its digest, the caller and the day, also when it was
// asked for through a group. Reading headers, resuming, learning that a file
// is unchanged and being refused count nothing. Readers see a file's total;
// administrators see who downloaded what, page by page, and only in their own
// tenant. Old daily records end, and totals stay.
func TestDownloadsAreRecordedOnceForEachTransfer(t *testing.T) {
	s, d, admin, i := schemaServer(t)
	mavenRepositories(t, s, i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "vault", Format: "generic", Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, s, i, store.Repository{Name: "all", Format: "generic", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"files"}}})
	reader := grantActor(t, d.OwnerDSN, i.Tenant, "reader", "reader")
	stranger := grantActor(t, d.OwnerDSN, "downloads-other", "operator", "admin")
	const body = "0123456789\n"
	digest := crypt.Digest([]byte(body))
	mavenPut(t, s, admin, "files", "a.txt", body)
	mavenPut(t, s, admin, "files", "denied.txt", "denied\n")
	mavenPut(t, s, admin, "vault", "secret.txt", "secret\n")
	if w := mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/files/decisions", fmt.Sprintf(`{"path":"denied.txt","digest":%q,"decision":"denied"}`, crypt.Digest([]byte("denied\n"))), "Idempotency-Key", "deny-download"); w.Code != 200 {
		t.Fatal("deny", w.Code, w.Body.String())
	}
	for _, request := range []struct {
		who, method, path string
		want              int
		headers           []string
	}{
		{reader, "GET", "/r/files/a.txt", 200, nil}, {reader, "GET", "/r/all/a.txt", 200, nil}, {admin, "GET", "/r/files/a.txt", 200, nil},
		{reader, "GET", "/r/files/a.txt", 206, []string{"Range", "bytes=0-3"}},
		// None of these is a download.
		{reader, "HEAD", "/r/files/a.txt", 200, nil}, {reader, "GET", "/r/files/a.txt", 206, []string{"Range", "bytes=4-"}},
		{reader, "GET", "/r/files/a.txt", 304, []string{"If-None-Match", `"sha256:` + digest + `"`}},
		{reader, "GET", "/r/files/a.txt", 304, []string{"If-Modified-Since", time.Now().Add(time.Hour).UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")}},
		{reader, "GET", "/r/files/denied.txt", 403, nil}, {reader, "GET", "/r/files/none.txt", 404, nil}, {reader, "GET", "/r/vault/secret.txt", 403, nil}, {stranger, "GET", "/r/files/a.txt", 404, nil},
	} {
		if w := mavenHTTP(t, s, request.who, request.method, request.path, "", request.headers...); w.Code != request.want {
			t.Fatal(request.method, request.path, request.headers, w.Code, "want", request.want)
		}
	}
	total := func(token, repo, path string) (int, store.DownloadTotal) {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/api/v1/repositories/"+repo+"/downloads?path="+url.QueryEscape(path), "")
		var out store.DownloadTotal
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if err := s.FlushDownloads(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, a := total(reader, "files", "a.txt")
	if code != 200 || a.Downloads != 4 || a.Last == nil || a.Since == nil || a.Last.Before(*a.Since) {
		t.Fatal("total", code, a)
	}
	if code, none := total(reader, "files", "denied.txt"); code != 200 || none.Downloads != 0 || none.Last != nil {
		t.Fatal("a file nobody received", code, none)
	}
	if code, _ := total(reader, "vault", "secret.txt"); code != 403 {
		t.Fatal("a total of a repository the reader may not read", code)
	}
	type page struct {
		Items []store.Download `json:"items"`
		Next  string           `json:"next"`
	}
	records := func(token, query string) (int, page) {
		t.Helper()
		w := mavenHTTP(t, s, token, "GET", "/api/v1/downloads?"+query, "")
		var out page
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, all := records(admin, "")
	counts := map[string]int64{}
	for _, r := range all.Items {
		if r.Repository != "files" || r.Path != "a.txt" || r.Digest != digest || r.Day != time.Now().UTC().Format(time.DateOnly) {
			t.Fatal("record", r)
		}
		counts[r.Actor] += r.Downloads
	}
	if code != 200 || len(all.Items) != 2 || counts["reader"] != 3 || counts[i.Actor] != 1 {
		t.Fatal("records", code, all.Items)
	}
	if code, _ := records(reader, ""); code != 403 {
		t.Fatal("a reader saw who downloaded what", code)
	}
	if code, other := records(stranger, ""); code != 200 || len(other.Items) != 0 {
		t.Fatal("another tenant's records", code, other)
	}
	if code, one := records(admin, "actor=reader&digest="+digest); code != 200 || len(one.Items) != 1 || one.Items[0].Downloads != 3 {
		t.Fatal("filtered records", code, one)
	}

	// Many servers' batches at once, with pages over the result.
	var writers sync.WaitGroup
	now := time.Now().UTC()
	for n := range 8 {
		writers.Go(func() {
			batch := []store.Download{}
			for k := range 600 {
				at := now.AddDate(0, 0, -(k % 3))
				batch = append(batch, store.Download{Repository: "files", Path: fmt.Sprintf("many/%d.txt", (k*7+n)%600), Day: at.Format(time.DateOnly), Digest: digest, Actor: "robot", Downloads: 1, First: at, Last: at})
			}
			if err := s.DB.RecordDownloads(context.Background(), i.Tenant, batch); err != nil {
				t.Error("batch", err)
			}
		})
	}
	writers.Wait()
	seen, sum, cursor := map[string]bool{}, int64(0), ""
	for {
		code, p := records(admin, "actor=robot&limit=500&cursor="+url.QueryEscape(cursor))
		if code != 200 || len(p.Items) == 0 || len(p.Items) > 500 {
			t.Fatal("page", code, len(p.Items))
		}
		for _, r := range p.Items {
			key := r.Day + r.Path
			if seen[key] {
				t.Fatal("a record on two pages", key)
			}
			seen[key], sum = true, sum+r.Downloads
		}
		if cursor = p.Next; cursor == "" {
			break
		}
	}
	if sum != 8*600 {
		t.Fatal("downloads after simultaneous batches", sum)
	}
	_, first := records(admin, "actor=robot&limit=500")
	if code, _ := records(admin, "actor=reader&limit=500&cursor="+url.QueryEscape(first.Next)); code != 400 {
		t.Fatal("a cursor under other filters", code)
	}
	for _, bad := range []string{"limit=0", "limit=1001", "from=yesterday", "digest=x", "unknown=1", "actor=a&actor=b"} {
		if code, _ := records(admin, bad); code < 400 || code >= 500 {
			t.Fatal("an invalid query", bad, code)
		}
	}

	// Records end after their time, a bounded number at once; totals stay.
	old := now.AddDate(0, 0, -100)
	if err := s.DB.RecordDownloads(t.Context(), i.Tenant, []store.Download{{Repository: "files", Path: "a.txt", Day: old.Format(time.DateOnly), Digest: digest, Actor: "past", Downloads: 5, First: old, Last: old}}); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.DB.ExpireDownloads(t.Context(), i.Tenant, 90, 1000); err != nil || removed != 1 {
		t.Fatal("expired records", removed, err)
	}
	if _, past := records(admin, "actor=past"); len(past.Items) != 0 {
		t.Fatal("an expired record is listed", past.Items)
	}
	if _, a := total(reader, "files", "a.txt"); a.Downloads != 9 || !a.Last.After(now.Add(-time.Hour)) {
		t.Fatal("the total after its records ended", a)
	}
}

// The log holds a bounded number of rows. When the database does not take
// them, downloads go on until it is full; then a new download is refused
// before its first byte, and what was gathered is written once the database
// is back. Written directly, a download without its record is refused at once.
func TestDownloadLogIsBoundedAndLosesNothing(t *testing.T) {
	s, d, admin, i := schemaServer(t)
	mavenRepositories(t, s, i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"})
	for n := range 4 {
		mavenPut(t, s, admin, "files", fmt.Sprintf("%d.txt", n), fmt.Sprintf("file %d\n", n))
	}
	if err := s.ConfigureDownloadLog(3, 90, false); err != nil {
		t.Fatal(err)
	}
	get := func(n int) *httptest.ResponseRecorder {
		return mavenHTTP(t, s, admin, "GET", fmt.Sprintf("/r/files/%d.txt", n), "")
	}
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	block := func() pgx.Tx {
		t.Helper()
		tx, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(t.Context(), `LOCK TABLE cratectl.artifact_downloads IN EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	recorded := func() (n int64) {
		t.Helper()
		if err := owner.QueryRow(t.Context(), `SELECT COALESCE(sum(downloads),0)::bigint FROM cratectl.artifact_downloads WHERE tenant=$1`, i.Tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	held := block()
	for range 2 {
		for n := range 3 {
			if w := get(n); w.Code != 200 {
				t.Fatal("a download while the log has room", n, w.Code)
			}
		}
	}
	if w := get(3); w.Code != 503 || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "download_log_unavailable") || strings.Contains(w.Body.String(), "file 3") {
		t.Fatal("a download the full log could not record", w.Code, w.Body.String())
	}
	if w := get(0); w.Code != 200 {
		t.Fatal("a download whose row the log already holds", w.Code)
	}
	if err := held.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w := get(3); w.Code != 200 {
		t.Fatal("a download after the database is back", w.Code, w.Body.String())
	}
	if n := recorded(); n != 7 {
		t.Fatal("the request that found the log full wrote it first", n)
	}
	if err := s.FlushDownloads(t.Context()); err != nil || recorded() != 8 {
		t.Fatal("every download is recorded once", err, recorded())
	}
	if err := s.FlushDownloads(t.Context()); err != nil || recorded() != 8 {
		t.Fatal("an empty batch changed a count", err)
	}
	if err := s.ConfigureDownloadLog(3, 90, true); err != nil {
		t.Fatal(err)
	}
	if w := get(0); w.Code != 200 || recorded() != 9 {
		t.Fatal("a direct record", w.Code, recorded())
	}
	held = block()
	if w := get(0); w.Code != 503 {
		t.Fatal("a download without its direct record", w.Code)
	}
	if err := held.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := recorded(); n != 9 {
		t.Fatal("a refused download was counted", n)
	}
}

// A policy with an idle time keeps a version while any file of it was
// downloaded within that time, counts no idle time from before recording
// began, and looks again at the moment it retires.
func TestRetentionKeepsVersionsInUse(t *testing.T) {
	s, d, admin, i := schemaServer(t)
	mavenRepositories(t, s, i, store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "hub", Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	change := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"used", "idle", "never", "late"} {
		mavenPut(t, s, admin, "files", name+"/file.txt", name+"\n")
	}
	policy := func(repo, key string, revision, idle int64) *httptest.ResponseRecorder {
		return mavenHTTP(t, s, admin, "PUT", "/api/v1/repositories/"+repo+"/retention-policies/unused", fmt.Sprintf(`{"expected_revision":%d,"min_age_seconds":60,"keep_last":0,"protect_tagged":false,"enabled":true,"min_idle_seconds":%d,"reason":"unused files","dry_run":false}`, revision, idle), "Idempotency-Key", key)
	}
	if w := policy("files", "idle-too-short", 0, 60); w.Code/100 != 4 {
		t.Fatal("an idle time below an hour", w.Code)
	}
	if w := policy("hub", "idle-for-hub", 0, 86400); w.Code/100 != 4 {
		t.Fatal("an idle time where versions are not downloaded by their own path", w.Code)
	}
	if w := policy("files", "idle-policy", 0, 30*86400); w.Code != 200 {
		t.Fatal("policy", w.Code, w.Body.String())
	}
	run := func(key string, body map[string]any) (*httptest.ResponseRecorder, store.RetentionPlan) {
		t.Helper()
		raw, _ := json.Marshal(body)
		w := mavenHTTP(t, s, admin, "POST", "/api/v1/repositories/files/retention-policies/unused/runs", string(raw), "Idempotency-Key", key)
		var plan store.RetentionPlan
		_ = json.Unmarshal(w.Body.Bytes(), &plan)
		return w, plan
	}
	statuses := func(plan store.RetentionPlan) string {
		out := []string{}
		for _, item := range plan.Items {
			out = append(out, strings.TrimSuffix(item.Path, "/file.txt")+"="+item.Status)
		}
		return strings.Join(out, " ")
	}
	change(`UPDATE cratectl.artifacts SET created_at=now()-interval '200 days' WHERE tenant=$1`, i.Tenant)
	w, plan := run("idle-preview-1", map[string]any{"expected_revision": 1, "reason": "unused files", "dry_run": true})
	if w.Code != 200 || statuses(plan) != "idle=in_use late=in_use never=in_use used=in_use" {
		t.Fatal("files nobody could have been seen to download", w.Code, statuses(plan), w.Body.String())
	}
	for _, name := range []string{"used", "idle", "late"} {
		if w := mavenHTTP(t, s, admin, "GET", "/r/files/"+name+"/file.txt", ""); w.Code != 200 {
			t.Fatal("download", name, w.Code)
		}
	}
	if err := s.FlushDownloads(t.Context()); err != nil {
		t.Fatal(err)
	}
	change(`UPDATE cratectl.download_recording SET since=now()-interval '100 days' WHERE tenant=$1`, i.Tenant)
	change(`UPDATE cratectl.artifact_downloads SET last_at=now()-interval '40 days' WHERE tenant=$1 AND path<>'used/file.txt'`, i.Tenant)
	w, plan = run("idle-preview-2", map[string]any{"expected_revision": 1, "reason": "unused files", "dry_run": true})
	if w.Code != 200 || statuses(plan) != "idle=eligible late=eligible never=eligible used=in_use" {
		t.Fatal("files by their last download", w.Code, statuses(plan))
	}
	w, _ = run("idle-run", map[string]any{"expected_revision": 1, "reason": "unused files", "dry_run": false, "evaluated_at": plan.EvaluatedAt, "preview_digest": plan.Digest})
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.Job == "" {
		t.Fatal("run", w.Code, w.Body.String())
	}
	// One of them is downloaded after its approval.
	if w := mavenHTTP(t, s, admin, "GET", "/r/files/late/file.txt", ""); w.Code != 200 || s.FlushDownloads(t.Context()) != nil {
		t.Fatal("a download after the approval", w.Code)
	}
	worker, err := s.DB.AuthenticateWorker(t.Context(), grantActor(t, d.OwnerDSN, i.Tenant, "idle-worker", "worker"))
	if err != nil {
		t.Fatal(err)
	}
	for outcome := ""; outcome != "succeeded"; {
		job, err := s.DB.ClaimJob(t.Context(), worker, "maintenance", "idle-worker", time.Minute)
		if err != nil {
			t.Fatal("claim", err)
		}
		if outcome, err = s.DB.StepRetention(t.Context(), worker, job); err != nil {
			t.Fatal("step", err)
		}
	}
	for name, want := range map[string]int{"used": 200, "late": 200, "idle": 404, "never": 404} {
		if w := mavenHTTP(t, s, admin, "GET", "/r/files/"+name+"/file.txt", ""); w.Code != want {
			t.Error("after the run", name, w.Code, "want", want)
		}
	}
}
