//go:build integration && (darwin || linux)

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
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
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Entries) != 1 || plan.Entries[0].Name != name {
		t.Fatal(w.Code, w.Body.String())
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
	// The process dies here: no result is recorded and its lease lapses.
	var removing string
	if e = owner.QueryRow(ctx, `SELECT payload->>'removing' FROM cratectl.jobs WHERE kind='storage.staging_reclaim'`).Scan(&removing); e != nil || removing != name {
		t.Fatal("removal intent was not committed before the effect", removing, e)
	}
	if _, e = owner.Exec(ctx, `UPDATE cratectl.jobs SET lease_until='epoch' WHERE kind='storage.staging_reclaim'`); e != nil {
		t.Fatal(e)
	}
	stop = repairWorker(t, s, d)
	defer stop()
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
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
