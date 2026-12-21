//go:build integration && (darwin || linux)

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

type stagingPreview struct {
	Entries []struct {
		Name string `json:"name"`
	} `json:"entries"`
	LegacyRepairs []string         `json:"legacy_repairs"`
	Excluded      map[string]int64 `json:"excluded"`
	Digest        string           `json:"preview_digest"`
	SafeToDelete  bool             `json:"safe_to_delete"`
	Job           string           `json:"job"`
}

func stagingName(t *testing.T) string {
	t.Helper()
	token, e := crypt.Token()
	if e != nil {
		t.Fatal(e)
	}
	return "upload-" + token
}

// Abandoned staging files are removed only when a completed inventory observed
// them, they are older than any live writer, and no repair job names them or
// their file identity. Each removal is fenced and journalled.
func TestStagingReclamationRemovesOnlyObservedAbandonedFiles(t *testing.T) {
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)

	// A completed corrupt-byte repair leaves a recorded source and a recorded
	// backup in staged/; both must survive reclamation however old they are.
	data := []byte("staging reclamation retained repair bytes")
	digest := crypt.Digest(data)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "reclaim-repo", "format": "generic"}, "create-reclaim"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	if w := repairBytes(t, s, token, "PUT", "/r/reclaim-repo/file", "", data); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	f, e := s.Blobs.Open(i.Tenant, digest)
	if e != nil {
		t.Fatal(e)
	}
	objectPath := f.Name()
	f.Close()
	staged := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(objectPath))), "staged")
	if e = os.WriteFile(objectPath, bytes.Repeat([]byte("%"), len(data)), 0600); e != nil {
		t.Fatal(e)
	}
	repairID := repairPlanHTTP(t, s, token, "reclaim-repo", "file", digest, "reclaim-repair-plan")
	if w := repairBytes(t, s, token, "PUT", "/api/v1/maintenance/repairs/"+repairID+"/source", "reclaim-repair-source", data); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, repairID, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	protected, e := os.ReadDir(staged)
	if e != nil || len(protected) != 2 {
		t.Fatal("expected one recorded source and one recorded backup", len(protected), e)
	}

	old := time.Now().Add(-48 * time.Hour)
	age := func(name string) {
		t.Helper()
		if e := os.Chtimes(filepath.Join(staged, name), old, old); e != nil {
			t.Fatal(e)
		}
	}
	for _, entry := range protected {
		age(entry.Name())
	}
	leftover := func(body string, aged bool) string {
		t.Helper()
		name := stagingName(t)
		if e := os.WriteFile(filepath.Join(staged, name), []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		if aged {
			age(name)
		}
		return name
	}
	removed := leftover("abandoned partial fill", true)
	changed := leftover("abandoned but later rewritten", true)
	referenced := leftover("abandoned but later named by a repair", true)
	recent := leftover("possibly a live writer", false)
	if e = os.WriteFile(filepath.Join(staged, "operator-notes"), []byte("not a staging name"), 0600); e != nil {
		t.Fatal(e)
	}
	age("operator-notes")

	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "reclaim-inventory")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var admitted struct {
		Job string `json:"job"`
	}
	if json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.Job == "" {
		t.Fatal(w.Body.String())
	}
	inventory := admitted.Job
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, inventory, func(j store.Job) bool { return j.State == "succeeded" })
	stop()

	preview := func(extra map[string]any) (int, stagingPreview, string) {
		t.Helper()
		body := map[string]any{"inventory": inventory, "reason": "reclaim abandoned fills after crash replay", "dry_run": true}
		for k, v := range extra {
			body[k] = v
		}
		key := ""
		if body["dry_run"] == false {
			key, _ = extra["key"].(string)
			delete(body, "key")
		}
		w := api("POST", "/api/v1/maintenance/staging-reclamations", body, key)
		var out stagingPreview
		if body["dry_run"] == true {
			_ = json.Unmarshal(w.Body.Bytes(), &out)
		} else {
			var admitted struct {
				Job string `json:"job"`
			}
			_ = json.Unmarshal(w.Body.Bytes(), &admitted)
			out.Job = admitted.Job
		}
		return w.Code, out, w.Body.String()
	}
	code, plan, raw := preview(nil)
	names := []string{}
	for _, entry := range plan.Entries {
		names = append(names, entry.Name)
	}
	want := []string{removed, changed, referenced}
	slices.Sort(want)
	slices.Sort(names)
	if code != 200 || !slices.Equal(names, want) || plan.SafeToDelete || len(plan.LegacyRepairs) != 0 || plan.Excluded["repair_reference"] != 2 || plan.Excluded["recent"] != 1 || plan.Excluded["unexpected_name"] != 1 {
		t.Fatal("preview selected the wrong staging files", code, raw)
	}
	for _, name := range []string{protected[0].Name(), protected[1].Name(), recent} {
		if strings.Contains(raw, name) {
			t.Fatal("preview exposed an excluded staging name", name)
		}
	}

	// A repair job from an earlier release may have left an unrecorded backup;
	// its ID must be acknowledged exactly before anything is admitted.
	if _, e = owner.Exec(ctx, `UPDATE cratectl.jobs SET payload=payload-'backup_reservations' WHERE kind='storage.repair'`); e != nil {
		t.Fatal(e)
	}
	code, legacy, raw := preview(nil)
	if code != 200 || !slices.Equal(legacy.LegacyRepairs, []string{repairID}) || legacy.Digest == plan.Digest {
		t.Fatal("legacy repair job was not listed and bound into the digest", code, raw)
	}
	reader, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, i.Tenant, "reclaim-reader", "reader", reader, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	other, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, "reclaim-other", "operator", "admin", other, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	for name, credential := range map[string]string{"reader": reader, "other": other} {
		expected := map[string]int{"reader": 403, "other": 404}[name]
		w := lifecycleHTTP(t, s, credential)("POST", "/api/v1/maintenance/staging-reclamations", map[string]any{"inventory": inventory, "reason": "cross boundary", "dry_run": true}, "")
		if w.Code != expected {
			t.Fatal("staging reclamation crossed role or tenant", name, w.Code, w.Body.String())
		}
	}
	for _, bad := range []map[string]any{
		{"dry_run": false, "preview_digest": legacy.Digest, "key": "reclaim-no-ack"},
		{"dry_run": false, "preview_digest": legacy.Digest, "acknowledged_legacy_repairs": []string{}, "key": "reclaim-empty-ack"},
		{"dry_run": false, "preview_digest": plan.Digest, "acknowledged_legacy_repairs": []string{repairID}, "key": "reclaim-old-digest"},
	} {
		if code, _, raw := preview(bad); code != 409 {
			t.Fatal("unacknowledged or stale reclamation admitted", bad, code, raw)
		}
	}
	for _, bad := range []map[string]any{
		{"dry_run": false, "preview_digest": legacy.Digest, "acknowledged_legacy_repairs": []string{repairID}},
		{"surprise": true},
		{"reason": " "},
		{"inventory": repairID},
	} {
		if code, _, raw := preview(bad); code != 400 {
			t.Fatal("malformed reclamation admitted", bad, code, raw)
		}
	}
	apply := map[string]any{"dry_run": false, "preview_digest": legacy.Digest, "acknowledged_legacy_repairs": []string{repairID}, "key": "reclaim-apply"}
	code, job, raw := preview(apply)
	if code != 202 || job.Job == "" {
		t.Fatal("exact acknowledged reclamation was not admitted", code, raw)
	}
	replay := api("POST", "/api/v1/maintenance/staging-reclamations", map[string]any{"inventory": inventory, "reason": "reclaim abandoned fills after crash replay", "dry_run": false, "preview_digest": legacy.Digest, "acknowledged_legacy_repairs": []string{repairID}}, "reclaim-apply")
	if replay.Code != 202 || replay.Header().Get("Idempotent-Replayed") != "true" || replay.Body.String() != raw {
		t.Fatal("reclamation replay changed", replay.Code, replay.Body.String())
	}

	// After admission one file is rewritten and another becomes a recorded
	// repair backup; the worker must recheck both before removing anything.
	if e = os.WriteFile(filepath.Join(staged, changed), []byte("rewritten after preview"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = owner.Exec(ctx, `UPDATE cratectl.jobs SET payload=jsonb_set(payload,'{retained_backups}',COALESCE(payload->'retained_backups','[]'::jsonb)||to_jsonb($1::text)) WHERE kind='storage.repair'`, referenced); e != nil {
		t.Fatal(e)
	}
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	for name, present := range map[string]bool{removed: false, changed: true, referenced: true, recent: true, "operator-notes": true, protected[0].Name(): true, protected[1].Name(): true} {
		if _, e := os.Lstat(filepath.Join(staged, name)); (e == nil) != present {
			t.Fatal("reclamation changed the wrong staging file", name, present, e)
		}
	}
	view := api("GET", "/api/v1/jobs/"+job.Job, nil, "")
	if view.Code != 200 || strings.Contains(view.Body.String(), i.CredentialHash) || strings.Contains(view.Body.String(), "requester") {
		t.Fatal("job view exposed the private requester fence", view.Code, view.Body.String())
	}
	var detail struct {
		Target struct {
			Outcomes []struct {
				Name   string `json:"name"`
				Result string `json:"result"`
			} `json:"outcomes"`
		} `json:"target"`
	}
	if e = json.Unmarshal(view.Body.Bytes(), &detail); e != nil {
		t.Fatal(e)
	}
	results := map[string]string{}
	for _, outcome := range detail.Target.Outcomes {
		results[outcome.Name] = outcome.Result
	}
	if len(results) != 3 || results[removed] != "removed" || results[changed] != "changed" || results[referenced] != "repair_reference" {
		t.Fatal("unexpected reclamation outcomes", view.Body.String())
	}
	var tombstones int
	var tombstoneName, tombstoneResult string
	if e = owner.QueryRow(ctx, `SELECT count(*),max(payload::jsonb->'data'->>'name'),max(payload::jsonb->'data'->>'result') FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.staging.reclaimed'`, i.Tenant).Scan(&tombstones, &tombstoneName, &tombstoneResult); e != nil {
		t.Fatal(e)
	}
	if tombstones != 1 || tombstoneName != removed || tombstoneResult != "removed" {
		t.Fatal("tombstone journal", tombstones, tombstoneName, tombstoneResult)
	}
}

// A worker that loses its process after committing removal intent and
// unlinking, but before recording the result, is resumed by the next worker,
// which records the absence and journals a tombstone instead of losing it.
func TestStagingReclamationRecordsRemovalIntentAcrossLostWorker(t *testing.T) {
	stagingInterruptedRemoval(t, "lost")
}

func TestStagingReclamationCompletesInterruptedRemovalOnCancellation(t *testing.T) {
	stagingInterruptedRemoval(t, "cancel")
}

func TestStagingReclamationKeepsCancellationAcrossReleaseAndBackoff(t *testing.T) {
	stagingInterruptedRemoval(t, "release")
}

func TestStagingReclamationReportsFailureWhenCancellationCannotFinish(t *testing.T) {
	stagingInterruptedRemoval(t, "exhaust")
}

func stagingInterruptedRemoval(t *testing.T, scenario string) {
	t.Helper()
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "reclaim-intent", "format": "generic"}, "create-intent"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	data := []byte("intent fixture")
	if w := repairBytes(t, s, token, "PUT", "/r/reclaim-intent/file", "", data); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	f, e := s.Blobs.Open(i.Tenant, crypt.Digest(data))
	if e != nil {
		t.Fatal(e)
	}
	staged := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(f.Name()))), "staged")
	f.Close()
	name := stagingName(t)
	if e = os.WriteFile(filepath.Join(staged, name), []byte("abandoned"), 0600); e != nil {
		t.Fatal(e)
	}
	old := time.Now().Add(-48 * time.Hour)
	if e = os.Chtimes(filepath.Join(staged, name), old, old); e != nil {
		t.Fatal(e)
	}
	var spare string
	if scenario == "exhaust" {
		spare = stagingName(t)
		if err := os.WriteFile(filepath.Join(staged, spare), []byte("abandoned"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(staged, spare), old, old); err != nil {
			t.Fatal(err)
		}
	}
	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "intent-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	request := map[string]any{"inventory": admitted.Job, "reason": "intent recovery", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/staging-reclamations", request, "")
	var plan stagingPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Entries) == 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	if spare != "" {
		if len(plan.Entries) != 2 {
			t.Fatal("expected two staging files")
		}
		if plan.Entries[0].Name == spare {
			name, spare = spare, name
		}
		if plan.Entries[1].Name != spare {
			t.Fatal("unexpected second staging entry")
		}
	} else if len(plan.Entries) != 1 {
		t.Fatal("expected one staging file")
	}
	if plan.Entries[0].Name != name {
		t.Fatal("unexpected first staging entry")
	}
	request["dry_run"] = false
	request["preview_digest"] = plan.Digest
	w = api("POST", "/api/v1/maintenance/staging-reclamations", request, "intent-apply")
	var job struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}

	credential, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, i.Tenant, "lost-worker", "worker", credential, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	wi, e := s.DB.AuthenticateWorker(ctx, credential)
	if e != nil {
		t.Fatal(e)
	}
	claimed, e := s.DB.ClaimJob(ctx, wi, "integrity", "lost-worker", time.Minute)
	if e != nil || claimed.ID() != job.Job {
		t.Fatal("reclamation was not claimed", claimed.ID(), e)
	}
	step, e := s.DB.NextStagingReclaim(ctx, wi, claimed)
	if e != nil || step.Done || step.Entry.Name != name {
		t.Fatal(step, e)
	}
	result, e := s.Blobs.ReclaimStaged(ctx, i.Tenant, step.Root, step.Entry.StagedFile)
	if e != nil || result != "removed" {
		t.Fatal(result, e)
	}
	// Interrupt the worker between the unlink and its result commit.
	var removing string
	if e = owner.QueryRow(ctx, `SELECT payload->>'removing' FROM cratectl.jobs WHERE kind='storage.staging_reclaim'`).Scan(&removing); e != nil || removing != name {
		t.Fatal("removal intent was not committed before the effect", removing, e)
	}
	want := "succeeded"
	attempts := 2
	if scenario != "lost" {
		w := api("POST", "/api/v1/jobs/"+job.Job+"/cancel", map[string]any{}, "cancel-staging-removal")
		var pending store.Job
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pending) != nil || pending.State != "cancel_requested" {
			t.Fatal("cancelling running reclamation", w.Code, pending.State)
		}
		want = "cancelled"
	}
	switch scenario {
	case "release":
		if e := s.DB.RenewJob(ctx, wi, claimed, time.Minute); e != nil {
			t.Fatal("renew during reconciliation", e)
		}
		if state, e := s.DB.ReleaseJob(ctx, wi, claimed); e != nil || state != "cancel_requested" {
			t.Fatal("graceful stop lost cancellation", state, e)
		}
		if e := s.DB.RecordStagingReclaim(ctx, wi, claimed, step.Entry, result); !errors.Is(e, store.ErrJobLeaseLost) {
			t.Fatal("released worker still owned the removal", e)
		}
		again, e := s.DB.ClaimJob(ctx, wi, "integrity", "reconcile-worker", time.Minute)
		if e != nil || again.State != "cancel_requested" || again.ID() != job.Job || again.CycleAttempts != 1 || again.Attempts != 2 {
			t.Fatal("incorrect release accounting", again.State, again.CycleAttempts, again.Attempts, e)
		}
		if state, e := s.DB.FailJob(ctx, wi, again, "reclaim_attempt_unconfirmed", false); e != nil || state != "cancel_requested" {
			t.Fatal("retry lost cancellation", state, e)
		}
		pending, e := s.DB.Job(ctx, i, job.Job)
		if e != nil || pending.FinishedAt != nil || pending.LastError != "reclaim_attempt_unconfirmed" || pending.AvailableAt.Sub(pending.UpdatedAt) < 4*time.Second {
			t.Fatal("cancellation did not retain retry backoff", pending.State, e)
		}
		if _, e := s.DB.ClaimJob(ctx, wi, "integrity", "too-early", time.Minute); !errors.Is(e, store.ErrNotFound) {
			t.Fatal("cancellation bypassed retry backoff", e)
		}
		attempts = 3
	case "exhaust":
		if _, e := s.DB.SetQueuePolicy(ctx, i, "cancel-budget", "cancel-budget", store.QueuePolicy{Queue: "integrity", Capacity: 100000, MaxRunning: 2, MaxAttempts: 1, RetrySeconds: 5, RetryMaxSeconds: 300}); e != nil {
			t.Fatal(e)
		}
		if state, e := s.DB.FailJob(ctx, wi, claimed, "reclaim_attempt_unconfirmed", false); e != nil || state != "failed" {
			t.Fatal("unresolved removal must fail when attempts run out", state, e)
		}
		unconfirmed, e := s.DB.Job(ctx, i, job.Job)
		var progress struct {
			Removing         string
			StopAfterRemoval bool `json:"stop_after_removal"`
		}
		if e != nil || unconfirmed.FinishedAt == nil || unconfirmed.LastError != "reclaim_attempt_unconfirmed" || json.Unmarshal(unconfirmed.Target, &progress) != nil || progress.Removing != name || !progress.StopAfterRemoval {
			t.Fatal("missing recovery information", unconfirmed.State, e)
		}
		// Redriving the failed reconciliation must not authorize the next file.
		w := api("POST", "/api/v1/jobs/"+job.Job+"/retry", map[string]any{}, "reconcile-failed-removal")
		if w.Code != 200 {
			t.Fatal("operator retry", w.Code)
		}
		var retry store.Job
		if json.Unmarshal(w.Body.Bytes(), &retry) != nil || retry.State != "cancel_requested" || retry.CycleAttempts != 0 || retry.Attempts != 1 {
			t.Fatal("operator retry lost stop after current file", retry.State)
		}
	default:
		if _, e = owner.Exec(ctx, `UPDATE cratectl.jobs SET lease_until='epoch' WHERE kind='storage.staging_reclaim'`); e != nil {
			t.Fatal(e)
		}
	}
	stop = repairWorker(t, s, d)
	defer stop()
	final := waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == want })
	if final.Attempts != attempts {
		t.Fatal("committed staging intent was not reconciled", final.State, final.Attempts)
	}
	if spare != "" {
		if b, err := os.ReadFile(filepath.Join(staged, spare)); err != nil || string(b) != "abandoned" {
			t.Fatal("retry continued to a second file after cancellation", err)
		}
	}
	var outcome, tombstone string
	if e = owner.QueryRow(ctx, `SELECT payload->'outcomes'->0->>'result' FROM cratectl.jobs WHERE kind='storage.staging_reclaim'`).Scan(&outcome); e != nil {
		t.Fatal(e)
	}
	if e = owner.QueryRow(ctx, `SELECT payload::jsonb->'data'->>'result' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.staging.reclaimed'`, i.Tenant).Scan(&tombstone); e != nil {
		t.Fatal(e)
	}
	if outcome != "absent_after_intent" || tombstone != "absent_after_intent" {
		t.Fatal("resumed worker did not record the lost removal", outcome, tombstone)
	}
}

// Legacy upload files under uploads/ are reclaimed only when no old-protocol
// session can still import their acknowledged prefix (ADR 0078). A session
// that still needs its file keeps it and can finish afterwards.
func TestStagingReclamationRemovesOnlyDeadLegacyUploadFiles(t *testing.T) {
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "legacy-oci", "format": "oci"}, "create-legacy-oci"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	repo := store.Repository{Name: "legacy-oci", Format: "oci", Mode: "hosted"}
	session := func(update string) string {
		t.Helper()
		id := beginUpload(t, s, ctx, i, repo)
		if _, e := s.Blobs.AppendUpload(ctx, i.Tenant, id, 0, strings.NewReader("first-UNACKNOWLEDGED")); e != nil {
			t.Fatal(e)
		}
		if e := s.DB.Tx(ctx, i, true, func(tx pgx.Tx) error {
			_, e := tx.Exec(ctx, `UPDATE cratectl.uploads SET `+update+` WHERE id=$1`, id)
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return id
	}
	needed := session(`parts_version=0,offset_bytes=5`)
	expired := session(`parts_version=0,offset_bytes=5,expires_at=clock_timestamp()-interval '1 hour'`)
	cancelled := session(`parts_version=0,offset_bytes=5,state='cancelled'`)
	imported := session(`offset_bytes=5`)
	empty := session(`parts_version=0,offset_bytes=0`)
	revived := session(`parts_version=0,offset_bytes=5,state='cancelled'`)
	orphanToken, _ := crypt.Token()
	recentToken, _ := crypt.Token()
	// The tenant root is three levels above any stored object.
	anchor, e := s.Blobs.Put(ctx, i.Tenant, strings.NewReader("legacy fixture anchor"), "", -1)
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.Blobs.Open(i.Tenant, anchor.Digest)
	if e != nil {
		t.Fatal(e)
	}
	uploads := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(f.Name()))), "uploads")
	f.Close()
	for _, name := range []string{orphanToken, recentToken, "not-an-upload-id"} {
		if e = os.WriteFile(filepath.Join(uploads, name), []byte("legacy bytes"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, name := range []string{needed, expired, cancelled, imported, empty, revived, orphanToken, "not-an-upload-id"} {
		if e = os.Chtimes(filepath.Join(uploads, name), old, old); e != nil {
			t.Fatal(e)
		}
	}

	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "legacy-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	request := map[string]any{"inventory": admitted.Job, "reason": "remove dead legacy upload files", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/staging-reclamations", request, "")
	var plan struct {
		Entries []struct {
			Area string `json:"area"`
			Name string `json:"name"`
		} `json:"entries"`
		Excluded map[string]int64 `json:"excluded"`
		Digest   string           `json:"preview_digest"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	got := []string{}
	for _, entry := range plan.Entries {
		if entry.Area != "uploads" {
			t.Fatal("unexpected staging entry", entry)
		}
		got = append(got, entry.Name)
	}
	want := []string{expired, cancelled, imported, empty, revived, orphanToken}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || plan.Excluded["upload_session_active"] != 1 || plan.Excluded["recent"] != 1 || plan.Excluded["unexpected_name"] != 1 {
		t.Fatal("legacy upload preview", w.Body.String())
	}
	request["dry_run"] = false
	request["preview_digest"] = plan.Digest
	w = api("POST", "/api/v1/maintenance/staging-reclamations", request, "legacy-apply")
	var job struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	// The invariant forbids reviving a session, so force one to check that the
	// worker still rechecks each session under its row lock.
	if e = s.DB.Tx(ctx, i, true, func(tx pgx.Tx) error {
		_, e := tx.Exec(ctx, `UPDATE cratectl.uploads SET state='active',expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, revived)
		return e
	}); e != nil {
		t.Fatal(e)
	}
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()

	results := map[string]string{}
	var raw []byte
	if e = owner.QueryRow(ctx, `SELECT payload->'outcomes' FROM cratectl.jobs WHERE kind='storage.staging_reclaim'`).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var outcomes []struct {
		Area   string `json:"area"`
		Name   string `json:"name"`
		Result string `json:"result"`
	}
	if e = json.Unmarshal(raw, &outcomes); e != nil {
		t.Fatal(e)
	}
	for _, o := range outcomes {
		results[o.Area+"/"+o.Name] = o.Result
	}
	for _, name := range []string{expired, cancelled, imported, empty, orphanToken} {
		if results["uploads/"+name] != "removed" {
			t.Fatal("dead legacy file outcome", name, results)
		}
		if _, e = os.Lstat(filepath.Join(uploads, name)); !os.IsNotExist(e) {
			t.Fatal("dead legacy file still present", name, e)
		}
	}
	if results["uploads/"+revived] != "upload_session_active" {
		t.Fatal("worker removed a file its session needs", results)
	}
	for _, name := range []string{needed, revived, recentToken, "not-an-upload-id"} {
		if _, e = os.Lstat(filepath.Join(uploads, name)); e != nil {
			t.Fatal("retained legacy file missing", name, e)
		}
	}
	var tombstones int
	if e = owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.staging.reclaimed' AND payload::jsonb->'data'->>'area'='uploads'`, i.Tenant).Scan(&tombstones); e != nil || tombstones != 5 {
		t.Fatal("legacy upload tombstones", tombstones, e)
	}

	// The retained session still finishes from its acknowledged prefix.
	digest := crypt.Digest([]byte("first-second"))
	rec := httptest.NewRecorder()
	s.oci(rec, httptest.NewRequest("PUT", "/?digest=sha256:"+digest, strings.NewReader("-second")).WithContext(ctx), i, repo, "app/blobs/uploads/"+needed)
	if rec.Code != 201 {
		t.Fatalf("retained legacy session did not finish: %d %s", rec.Code, rec.Body.String())
	}
}
