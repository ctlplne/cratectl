//go:build integration && (darwin || linux)

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type casPreview struct {
	Entries []struct {
		Digest string `json:"digest"`
	} `json:"entries"`
	Excluded     map[string]int64 `json:"excluded"`
	Digest       string           `json:"preview_digest"`
	SafeToDelete bool             `json:"safe_to_delete"`
	Job          string           `json:"job"`
}

// Unreferenced CAS objects are removed only when a completed inventory observed
// them clean and old, no reference column names them, and the inode is still
// the observed one. A transaction that began before a reclamation cannot then
// record a reference to the removed bytes (ADR 0077).
func TestCASReclamationRemovesOnlyUnreferencedObservedObjects(t *testing.T) {
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "cas-repo", "format": "generic"}, "create-cas-repo"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	old := time.Now().Add(-48 * time.Hour)
	path := func(digest string) string {
		t.Helper()
		f, e := s.Blobs.Open(i.Tenant, digest)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		return f.Name()
	}
	age := func(digest string) {
		t.Helper()
		if e := os.Chtimes(path(digest), old, old); e != nil {
			t.Fatal(e)
		}
	}
	// An orphan is what a fill leaves when it dies after Put and before its
	// reference commits.
	orphan := func(body string, aged bool) string {
		t.Helper()
		o, e := s.Blobs.Put(ctx, i.Tenant, strings.NewReader(body), "", -1)
		if e != nil {
			t.Fatal(e)
		}
		if aged {
			age(o.Digest)
		}
		return o.Digest
	}
	published := []byte("cas reclamation published bytes")
	if w := repairBytes(t, s, token, "PUT", "/r/cas-repo/kept", "", published); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	kept := crypt.Digest(published)
	age(kept)
	removed := orphan("abandoned fill one", true)
	fenced := orphan("abandoned fill raced by an open transaction", true)
	replaced := orphan("abandoned fill stored again after preview", true)
	adopted := orphan("abandoned fill published after preview", true)
	recent := orphan("possibly a live fill", false)
	corrupt := orphan("abandoned fill with damaged bytes", false)
	if e = os.WriteFile(path(corrupt), bytes.Repeat([]byte("#"), len("abandoned fill with damaged bytes")), 0600); e != nil {
		t.Fatal(e)
	}
	age(corrupt)

	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "cas-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil || admitted.Job == "" {
		t.Fatal(w.Code, w.Body.String())
	}
	inventory := admitted.Job
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, inventory, func(j store.Job) bool { return j.State == "succeeded" })
	stop()

	const reason = "reclaim bytes abandoned by crashed fills"
	request := func(credential string, extra map[string]any) (int, casPreview, string) {
		t.Helper()
		body := map[string]any{"inventory": inventory, "reason": reason, "dry_run": true}
		key := ""
		for k, v := range extra {
			if k == "key" {
				key = v.(string)
				continue
			}
			body[k] = v
		}
		w := lifecycleHTTP(t, s, credential)("POST", "/api/v1/maintenance/cas-reclamations", body, key)
		var out casPreview
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out, w.Body.String()
	}
	code, plan, raw := request(token, nil)
	digests := []string{}
	for _, entry := range plan.Entries {
		digests = append(digests, entry.Digest)
	}
	want := []string{removed, fenced, replaced, adopted}
	slices.Sort(want)
	slices.Sort(digests)
	if code != 200 || !slices.Equal(digests, want) || plan.SafeToDelete || plan.Excluded["referenced"] != 1 || plan.Excluded["recent"] != 1 || plan.Excluded["integrity_finding"] != 1 {
		t.Fatal("preview selected the wrong objects", code, raw)
	}
	for _, digest := range []string{kept, recent, corrupt} {
		if strings.Contains(raw, digest) {
			t.Fatal("preview exposed an excluded object", digest)
		}
	}

	reader, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, i.Tenant, "cas-reader", "reader", reader, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	other, _ := crypt.Token()
	if e = store.Provision(ctx, d.OwnerDSN, "cas-other", "operator", "admin", other, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	for name, credential := range map[string]string{"reader": reader, "other": other} {
		if code, _, raw := request(credential, nil); code != map[string]int{"reader": 403, "other": 404}[name] {
			t.Fatal("CAS reclamation crossed role or tenant", name, code, raw)
		}
	}
	for _, bad := range []map[string]any{{"dry_run": false, "preview_digest": plan.Digest}, {"surprise": true}, {"reason": " "}, {"inventory": "1:repair-" + strings.Repeat("a", 64)}, {"preview_digest": plan.Digest}} {
		if code, _, raw := request(token, bad); code != 400 {
			t.Fatal("malformed CAS reclamation admitted", bad, code, raw)
		}
	}
	if code, _, raw := request(token, map[string]any{"dry_run": false, "preview_digest": strings.Repeat("0", 64), "key": "cas-stale"}); code != 409 {
		t.Fatal("stale preview admitted", code, raw)
	}

	// A transaction that will try to record a reference begins before the
	// reclamation is admitted, as a mount or restore reading an older row would.
	early, e := owner.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer early.Rollback(ctx)
	if _, e = early.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, i.Tenant); e != nil {
		t.Fatal(e)
	}

	apply := map[string]any{"dry_run": false, "preview_digest": plan.Digest, "key": "cas-apply"}
	code, job, raw := request(token, apply)
	if code != 202 || job.Job == "" {
		t.Fatal("exact CAS reclamation was not admitted", code, raw)
	}
	if code, _, replay := request(token, apply); code != 202 || replay != raw {
		t.Fatal("CAS reclamation replay changed", code, replay)
	}
	if code, _, raw := request(token, nil); code != 409 || !strings.Contains(raw, "cas_reclamation_busy") {
		t.Fatal("a second reclamation previewed while one is queued", code, raw)
	}

	// After admission one object is stored again and another is published.
	if _, e = s.Blobs.Put(ctx, i.Tenant, strings.NewReader("abandoned fill stored again after preview"), replaced, -1); e != nil {
		t.Fatal(e)
	}
	if w := repairBytes(t, s, token, "PUT", "/r/cas-repo/adopted", "", []byte("abandoned fill published after preview")); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()

	for digest, present := range map[string]bool{removed: false, fenced: false, replaced: true, adopted: true, kept: true, recent: true, corrupt: true} {
		f, e := s.Blobs.Open(i.Tenant, digest)
		if e == nil {
			f.Close()
		}
		if (e == nil) != present {
			t.Fatal("reclamation changed the wrong object", digest, present, e)
		}
	}
	for _, check := range []struct {
		url  string
		body []byte
	}{{"/r/cas-repo/kept", published}, {"/r/cas-repo/adopted", []byte("abandoned fill published after preview")}} {
		if w := repairBytes(t, s, token, "GET", check.url, "", nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), check.body) {
			t.Fatal("referenced bytes were not served after reclamation", check.url, w.Code)
		}
	}
	staged, e := os.ReadDir(filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(path(kept)))), "staged"))
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range staged {
		if strings.HasPrefix(entry.Name(), "reclaim-") {
			t.Fatal("quarantine name remains after reclamation", entry.Name())
		}
	}

	view := api("GET", "/api/v1/jobs/"+job.Job, nil, "")
	if view.Code != 200 || strings.Contains(view.Body.String(), i.CredentialHash) || strings.Contains(view.Body.String(), "requester") {
		t.Fatal("job view exposed the private requester fence", view.Code, view.Body.String())
	}
	var detail struct {
		Target struct {
			Outcomes []struct {
				Digest string `json:"digest"`
				Result string `json:"result"`
			} `json:"outcomes"`
		} `json:"target"`
	}
	if e = json.Unmarshal(view.Body.Bytes(), &detail); e != nil {
		t.Fatal(e)
	}
	results := map[string]string{}
	for _, outcome := range detail.Target.Outcomes {
		results[outcome.Digest] = outcome.Result
	}
	if results[removed] != "removed" || results[fenced] != "removed" || results[replaced] != "changed" || results[adopted] != "referenced" || len(results) != 4 {
		t.Fatal("recorded outcomes differ", results)
	}
	var tombstones []string
	if e = owner.QueryRow(ctx, `SELECT COALESCE(array_agg(payload::jsonb->'data'->>'digest' ORDER BY 1),'{}') FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.cas.reclaimed'`, i.Tenant).Scan(&tombstones); e != nil || len(tombstones) != 2 || !slices.Contains(tombstones, removed) || !slices.Contains(tombstones, fenced) {
		t.Fatal("journal tombstones differ", tombstones, e)
	}

	// The early transaction can no longer name the removed bytes.
	_, e = early.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest) VALUES($1,'cas-repo','image','late',$2)`, i.Tenant, "sha256:"+fenced)
	var pg *pgconn.PgError
	if !errors.As(e, &pg) || pg.Code != "40001" || !store.CASReferenceFenced(e) {
		t.Fatal("a transaction older than the reclamation recorded a reference to removed bytes", e)
	}
	early.Rollback(ctx)
	// A transaction that begins afterwards is not fenced: a new Put stores the
	// bytes again before such a reference can be served.
	late, e := owner.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = late.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, i.Tenant); e != nil {
		t.Fatal(e)
	}
	if _, e = late.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest) VALUES($1,'cas-repo','image','late',$2)`, i.Tenant, fenced); e != nil {
		t.Fatal("a later transaction was fenced", e)
	}
	if e = late.Rollback(ctx); e != nil {
		t.Fatal(e)
	}
	strict, e := owner.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if e != nil {
		t.Fatal(e)
	}
	defer strict.Rollback(ctx)
	if _, e = strict.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, i.Tenant); e != nil {
		t.Fatal(e)
	}
	if _, e = strict.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest) VALUES($1,'cas-repo','image','strict',$2)`, i.Tenant, kept); !errors.As(e, &pg) || pg.Code != "0A000" {
		t.Fatal("a repeatable read writer bypassed the reference fence", e)
	}
}

// Every live column that can name stored bytes is fenced. Columns that only
// hold digests of other things are listed here with the reason.
func TestCASReferenceFenceCoversEveryDigestColumn(t *testing.T) {
	_, d, _, _ := schemaServer(t)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	notBytes := map[string]string{
		"cas_reclamations.digest":                     "the fence record itself",
		"cas_reclaim_schedules.preview_digest":        "a digest of the reclamation preview a scheduled run approved",
		"artifact_sboms.artifact_digest":              "binds an SBOM to bytes its artifact row references",
		"artifact_sboms.document_sha256":              "a digest of the SBOM document kept in the row",
		"artifact_scans.artifact_digest":              "binds a scan to bytes its artifact row references",
		"artifact_vex.artifact_digest":                "binds VEX statements to bytes their artifact row references",
		"intelligence_snapshots.manifest_sha256":      "a digest of the signed snapshot manifest; archives are referenced by artifact rows",
		"artifact_scans.policy_sha256":                "a digest of the evaluated policy",
		"build_artifacts.digest":                      "build records name outputs, which their artifact rows reference, and dependencies that may be stored elsewhere",
		"releases.manifest_digest":                    "a digest of the release manifest; promoted bytes are referenced by their artifact rows",
		"replication_conflicts.local_digest":          "conflict history; the held copy is referenced by its artifact row",
		"replication_conflicts.source_digest":         "conflict history naming the source's bytes, which were never stored",
		"content_decisions.digest":                    "a policy decision outlives its bytes",
		"download_records.digest":                     "download history; it outlives the bytes it names",
		"event_projections.digest":                    "journal history",
		"integrity_observations.digest":               "inspection history",
		"inventory_entries.digest":                    "inventory history",
		"sweep_items.digest":                          "captured inspection sets; reclamation refuses to run beside a sweep",
		"integrity_schedules.cursor_digest":           "a scheduler cursor",
		"go_checksum_checkpoint_revisions.key_digest": "a key fingerprint",
		"go_checksum_checkpoints.key_digest":          "a key fingerprint",
		"go_module_checksum_receipts.key_digest":      "a key fingerprint",
		"go_checksum_failures.key_digest":             "a key fingerprint",
		"go_checksum_forks.key_digest":                "a key fingerprint",
		"go_checksum_legacy_reviews.key_digest":       "a key fingerprint",
		"go_checksum_legacy_incidents.key_digest":     "a key fingerprint",
	}
	fenced := store.CASReferenceColumns()
	rows, e := owner.Query(ctx, `SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='cratectl' AND (column_name LIKE '%digest%' OR column_name LIKE '%sha256%') ORDER BY 1,2`)
	if e != nil {
		t.Fatal(e)
	}
	type column struct{ table, name string }
	columns := []column{}
	for rows.Next() {
		var c column
		if e = rows.Scan(&c.table, &c.name); e != nil {
			t.Fatal(e)
		}
		columns = append(columns, c)
	}
	if rows.Err() != nil || len(columns) < 20 {
		t.Fatal("schema enumeration failed", len(columns), rows.Err())
	}
	for _, c := range columns {
		table, column := c.table, c.name
		if _, ok := notBytes[table+"."+column]; ok {
			continue
		}
		if !slices.Contains(fenced[table], column) {
			t.Error("digest column is neither fenced nor explained", table+"."+column)
		}
		var trigger bool
		if e := owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('cratectl.'||$1)::regclass AND tgname='cas_reference_fence' AND tgenabled='O')`, table).Scan(&trigger); e != nil || !trigger {
			t.Error("fenced table has no enabled trigger", table, e)
		}
	}
}

// A worker that commits removal intent and unlinks the object, then dies
// before recording, is resumed by another worker. The outcome and tombstone
// are absent_after_intent, and the reclamation record still fences
// transactions that began before it.
func TestCASReclamationRecordsRemovalIntentAcrossLostWorker(t *testing.T) {
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "cas-intent", "format": "generic"}, "create-cas-intent"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	// A published file creates the tenant's checked storage root.
	if w := repairBytes(t, s, token, "PUT", "/r/cas-intent/file", "", []byte("cas intent published")); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	o, e := s.Blobs.Put(ctx, i.Tenant, strings.NewReader("cas intent orphan"), "", -1)
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.Blobs.Open(i.Tenant, o.Digest)
	if e != nil {
		t.Fatal(e)
	}
	object := f.Name()
	f.Close()
	old := time.Now().Add(-48 * time.Hour)
	if e = os.Chtimes(object, old, old); e != nil {
		t.Fatal(e)
	}
	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "cas-intent-inventory")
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
	w = api("POST", "/api/v1/maintenance/cas-reclamations", request, "")
	var plan casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Entries) != 1 || plan.Entries[0].Digest != o.Digest {
		t.Fatal(w.Code, w.Body.String())
	}
	request["dry_run"] = false
	request["preview_digest"] = plan.Digest
	w = api("POST", "/api/v1/maintenance/cas-reclamations", request, "cas-intent-apply")
	var job struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	// A transaction, on its own connection, that is open before the removal
	// intent commits.
	other, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close(ctx)
	early, e := other.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer early.Rollback(ctx)
	if _, e = early.Exec(ctx, `SELECT 1`); e != nil {
		t.Fatal(e)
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
	root, e := s.Blobs.InventoryRoot(i.Tenant)
	if e != nil {
		t.Fatal(e)
	}
	checkpoints, e := s.Blobs.JournalCheckpoints(i.Tenant, root)
	if e != nil {
		t.Fatal(e)
	}
	step, e := s.DB.NextCASReclaim(ctx, wi, claimed, root, checkpoints)
	if e != nil || step.Done || step.Entry.Digest != o.Digest {
		t.Fatal(step, e)
	}
	result, e := s.Blobs.ReclaimCAS(ctx, i.Tenant, step.Root, step.Entry.CASFile, step.Quarantine)
	if e != nil || result != "removed" {
		t.Fatal(result, e)
	}
	// The process dies here: no result is recorded and its lease lapses.
	var removing string
	if e = owner.QueryRow(ctx, `SELECT payload->>'removing' FROM cratectl.jobs WHERE kind='storage.cas_reclaim'`).Scan(&removing); e != nil || removing != o.Digest {
		t.Fatal("removal intent was not committed before the effect", removing, e)
	}
	if _, e = owner.Exec(ctx, `UPDATE cratectl.jobs SET lease_until='epoch' WHERE kind='storage.cas_reclaim'`); e != nil {
		t.Fatal(e)
	}
	stop = repairWorker(t, s, d)
	defer stop()
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	var outcome, tombstone string
	if e = owner.QueryRow(ctx, `SELECT payload->'outcomes'->0->>'result' FROM cratectl.jobs WHERE kind='storage.cas_reclaim'`).Scan(&outcome); e != nil {
		t.Fatal(e)
	}
	if e = owner.QueryRow(ctx, `SELECT payload::jsonb->'data'->>'result' FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.cas.reclaimed'`, i.Tenant).Scan(&tombstone); e != nil {
		t.Fatal(e)
	}
	if outcome != "absent_after_intent" || tombstone != "absent_after_intent" {
		t.Fatal("resumed worker did not record the lost removal", outcome, tombstone)
	}
	if _, e = os.Lstat(object); !os.IsNotExist(e) {
		t.Fatal("object reappeared", e)
	}
	// The transaction opened before the intent still cannot reference it.
	var pg *pgconn.PgError
	if _, e = early.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, i.Tenant); e != nil {
		t.Fatal(e)
	}
	if _, e = early.Exec(ctx, `INSERT INTO cratectl.tags(tenant,repository,image,tag,digest) VALUES($1,'cas-intent','image','late',$2)`, i.Tenant, o.Digest); !errors.As(e, &pg) || pg.Code != "40001" {
		t.Fatal("a transaction older than the lost worker's intent referenced removed bytes", e)
	}
}

// A journal that stops matching the storage checkpoints after admission, as
// after a metadata restore, makes the worker retain every admitted object the
// lost metadata might name, and the divergence is recorded for every later
// preview (ADR 0079).
func TestCASReclamationRetainsObjectsWhenJournalDivergesAfterAdmission(t *testing.T) {
	s, d, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, e := pgx.Connect(ctx, d.OwnerDSN)
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "cas-diverge", "format": "generic"}, "create-cas-diverge"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	if w := repairBytes(t, s, token, "PUT", "/r/cas-diverge/file", "", []byte("cas divergence published")); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	o, e := s.Blobs.Put(ctx, i.Tenant, strings.NewReader("cas divergence orphan"), "", -1)
	if e != nil {
		t.Fatal(e)
	}
	f, e := s.Blobs.Open(i.Tenant, o.Digest)
	if e != nil {
		t.Fatal(e)
	}
	object := f.Name()
	f.Close()
	old := time.Now().Add(-48 * time.Hour)
	if e = os.Chtimes(object, old, old); e != nil {
		t.Fatal(e)
	}
	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "cas-diverge-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	request := map[string]any{"inventory": admitted.Job, "reason": "divergence after admission", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/cas-reclamations", request, "")
	var plan casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Entries) != 1 || plan.Entries[0].Digest != o.Digest {
		t.Fatal(w.Code, w.Body.String())
	}
	request["dry_run"] = false
	request["preview_digest"] = plan.Digest
	w = api("POST", "/api/v1/maintenance/cas-reclamations", request, "cas-diverge-apply")
	var job struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	// The journal no longer holds the checkpointed event: every checkpoint now
	// names a hash this database never chained.
	root, e := s.Blobs.InventoryRoot(i.Tenant)
	if e != nil {
		t.Fatal(e)
	}
	checkpoints, e := s.Blobs.JournalCheckpoints(i.Tenant, root)
	if e != nil || len(checkpoints.Checkpoints) == 0 {
		t.Fatal("the worker recorded no journal checkpoint", checkpoints, e)
	}
	for n := range checkpoints.Checkpoints {
		checkpoints.Checkpoints[n].Hash = strings.Repeat("0", 64)
	}
	if e = s.Blobs.WriteJournalCheckpoints(i.Tenant, root, checkpoints); e != nil {
		t.Fatal(e)
	}
	stop = repairWorker(t, s, d)
	defer stop()
	waitRepair(t, s, i, job.Job, func(j store.Job) bool { return j.State == "succeeded" })
	var outcome string
	var tombstones int
	if e = owner.QueryRow(ctx, `SELECT payload->'outcomes'->0->>'result' FROM cratectl.jobs WHERE kind='storage.cas_reclaim'`).Scan(&outcome); e != nil {
		t.Fatal(e)
	}
	if e = owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events WHERE tenant=$1 AND payload::jsonb->>'kind'='storage.cas.reclaimed'`, i.Tenant).Scan(&tombstones); e != nil {
		t.Fatal(e)
	}
	if outcome != "metadata_restored" || tombstones != 0 {
		t.Fatal("the worker did not retain the admitted object", outcome, tombstones)
	}
	if _, e = os.Lstat(object); e != nil {
		t.Fatal("admitted object was removed after divergence", e)
	}
	// The worker records the divergence and restarts its checkpoints.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if checkpoints, e = s.Blobs.JournalCheckpoints(i.Tenant, root); e == nil && len(checkpoints.Divergences) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("divergence was not recorded", checkpoints, e)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The worker may checkpoint again before this read; every checkpoint
	// after the divergence names a hash this database chained.
	if d := checkpoints.Divergences[0]; d.RestorePointNS != 0 || len(checkpoints.Checkpoints) == 0 {
		t.Fatal("divergence record", checkpoints)
	}
	for _, c := range checkpoints.Checkpoints {
		if c.Hash == strings.Repeat("0", 64) {
			t.Fatal("a diverged checkpoint was kept", checkpoints)
		}
	}
	request["dry_run"] = true
	delete(request, "preview_digest")
	w = api("POST", "/api/v1/maintenance/cas-reclamations", request, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil || len(plan.Entries) != 0 || plan.Excluded["metadata_restored"] != 1 {
		t.Fatal("a recorded divergence offered the object", w.Code, w.Body.String())
	}
}
