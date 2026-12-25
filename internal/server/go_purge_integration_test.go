//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestGoPurgeRequiresWholeRetiredVersion(t *testing.T) {
	testGoPurge(t, false)
}

func TestGoPurgeCollectsOnlyUnpinnedBucketCopies(t *testing.T) {
	testGoPurge(t, true)
}

// The server uses the in-process HTTP harness, leaving the owned port
// for stock Versity Gateway. Inspect bytes independently with stock curl.
func goPurgeBucket(t *testing.T, s *Server, tenant string, processes *reclaimProcesses) (verify func(string, string), offline func(), restart func()) {
	t.Helper()
	access, err := crypt.RandomHex(10)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := crypt.RandomHex(20)
	if err != nil {
		t.Fatal(err)
	}
	const bucket = "cratectl-go-purge"
	const bind = "127.0.0.1:38443"
	data := t.TempDir()
	endpoint, stop := startObjectStoreGateway(t, data, bind, access, secret)
	offline = func() {
		if stop != nil {
			stop()
			stop = nil
		}
	}
	t.Cleanup(offline)
	restart = func() {
		t.Helper()
		if stop != nil {
			t.Fatal("gateway still running")
		}
		_, stop = startObjectStoreGateway(t, data, bind, access, secret)
	}
	if code, _ := s3curl(t, access, secret, "--request", "PUT", endpoint+"/"+bucket); code != "200" {
		t.Fatal("create bucket", code)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: bucket, Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs.SetRemote(remote, nil)
	if processes != nil {
		config, err := json.Marshal(map[string]string{"endpoint": endpoint, "bucket": bucket, "region": "us-east-1", "access_key_id": access, "secret_access_key": secret})
		file := filepath.Join(processes.private, "object-store.json")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, config, 0600); err != nil {
			t.Fatal(err)
		}
		processes.workerArgs = workerObjectStoreArgs(file)
	}
	verify = func(digest, want string) {
		t.Helper()
		code, body := s3curl(t, access, secret, endpoint+"/"+bucket+"/"+remote.Key(tenant, digest))
		if code != want || code == "200" && crypt.Digest([]byte(body)) != digest {
			t.Fatal("bucket content", digest, code, "want", want)
		}
	}
	return verify, offline, restart
}

func testGoPurge(t *testing.T, bucket bool) {
	s, d, token, i := schemaServer(t)
	var verify func(string, string)
	if bucket {
		verify, _, _ = goPurgeBucket(t, s, i.Tenant, nil)
	}
	ctx := context.Background()
	api := lifecycleHTTP(t, s, token)
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	const repo = "go-purge"
	const base = "/api/v1/repositories/" + repo
	mavenRepositories(t, s, i, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	c := gomodule.Coordinate{Module: "go.cratectl.invalid/Owned/lib", Version: "v1.0.0"}
	next := gomodule.Coordinate{Module: c.Module, Version: "v1.1.0"}
	var shared []byte
	for _, version := range []gomodule.Coordinate{c, next} {
		archive, mod := goPublicationFixture(t, version, version.Version)
		shared = mod
		if w := goHTTP(t, s, token, "PUT", "/go/"+repo+"/"+version.Prefix()+".zip", archive); w.Code != 201 {
			t.Fatal("publish", w.Code, w.Body.String())
		}
	}
	digests := make(map[string]string)
	for _, a := range goInventory(t, s, i, repo) {
		digests[a.Path] = a.Digest
	}
	age := func() {
		t.Helper()
		if _, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=clock_timestamp()-interval '2 hours' WHERE tenant=$1 AND repository=$2`, i.Tenant, repo); err != nil {
			t.Fatal(err)
		}
	}
	change := func(kind, action string, want int) {
		t.Helper()
		path := c.Prefix() + "." + kind
		state, err := s.DB.ArtifactState(ctx, i, repo, path)
		if err != nil {
			t.Fatal(err)
		}
		input := store.ArtifactStateRequest{Path: path, Digest: digests[path], Action: action, ExpectedRevision: state.Revision, Reason: "exercise version " + action}
		if w := api("PUT", base+"/artifacts/lifecycle", input, "go-purge-"+kind+"-"+action); w.Code != want {
			t.Fatal(action, kind, w.Code, w.Body.String())
		}
	}
	request := store.PurgeRequest{RetiredSeconds: 3600, MaxTargets: 3, Reason: "collect withdrawn versions", DryRun: true}
	preview := func(limit int) store.PurgePlan {
		t.Helper()
		input := request
		input.MaxTargets = limit
		w := api("POST", base+"/purges", input, "")
		var plan store.PurgePlan
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
			t.Fatal("preview", w.Code, w.Body.String())
		}
		return plan
	}
	// An acknowledged live set and a later retired export independently pin these bytes.
	const sets = "/api/v1/go/export-sets"
	setReq := store.GoExportSetRequest{Entries: []store.GoExportSetEntry{{Repository: repo, Module: c.Module, Version: c.Version}}, LifetimeSeconds: 300, MaxArtifactBytes: 1 << 20}
	var set store.GoExportSetSession
	if w := api("POST", sets, setReq, "set-before-retirement"); w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &set) != nil {
		t.Fatal("set", w.Code, w.Body.String())
	}
	ack := store.GoExportChange{Action: "acknowledge", ExpectedGeneration: 1, ManifestSHA256: set.Manifest.Digest}
	if w := api("POST", sets+"/"+set.ID+"/control", ack, "ack-set"); w.Code != 200 {
		t.Fatal("ack", w.Code, w.Body.String())
	}
	change("zip", "delete", 200)
	age()
	if plan := preview(3); len(plan.Items) != 0 || plan.Skipped["incomplete"] != 1 {
		t.Fatal("partly retired version", plan)
	}
	change("mod", "delete", 200)
	change("info", "delete", 200)
	if plan := preview(3); len(plan.Items) != 0 || plan.Skipped["recent"] != 3 {
		t.Fatal("recent sibling", plan)
	}
	age()
	if plan := preview(2); len(plan.Items) != 0 || !plan.More {
		t.Fatal("split version at limit", plan)
	}
	plan := preview(3)
	if len(plan.Items) != 3 || plan.More {
		t.Fatal("complete version", plan)
	}
	change("mod", "hold", 200)
	apply := request
	apply.DryRun, apply.PreviewDigest = false, plan.Digest
	if w := api("POST", base+"/purges", apply, "stale-go-purge"); w.Code != 409 {
		t.Fatal("hold after preview", w.Code, w.Body.String())
	}
	if plan := preview(3); len(plan.Items) != 0 || plan.Skipped["held"] != 3 {
		t.Fatal("held sibling", plan)
	}
	change("mod", "release_hold", 200)
	age()
	plan = preview(3)
	if len(plan.Items) != 3 || plan.More {
		t.Fatal("released version", plan)
	}
	export := store.GoExportRequest{Repository: repo, Module: c.Module, Version: c.Version, Retired: true, LifetimeSeconds: 300}
	var session store.GoExportSession
	if w := api("POST", "/api/v1/go/exports", export, "before-purge"); w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil {
		t.Fatal("create snapshot", w.Code, w.Body.String())
	}
	apply.PreviewDigest = plan.Digest
	w := api("POST", base+"/purges", apply, "apply-go-purge")
	replay := api("POST", base+"/purges", apply, "apply-go-purge")
	var applied store.PurgePlan
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &applied) != nil || applied.Purged != 3 || replay.Code != 200 || replay.Header().Get("Idempotent-Replayed") != "true" || !bytes.Equal(w.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("apply or replay", w.Code, w.Body.String(), replay.Code)
	}
	sessionPath := "/api/v1/go/exports/" + session.ID
	if w = api("GET", sessionPath+"/zip?generation=1", nil, ""); w.Code != 410 {
		t.Fatal("served purged snapshot", w.Code)
	}
	if w = api("POST", "/api/v1/go/exports/preview", export, ""); w.Code != 410 {
		t.Fatal("exported purged version", w.Code)
	}
	old := time.Now().Add(-48 * time.Hour)
	paths := map[string]string{}
	expected := map[string]bool{}
	for n, kind := range []string{"info", "mod", "zip"} {
		item := plan.Items[n]
		if item.Path != c.Prefix()+"."+kind {
			t.Fatal("order", item.Path)
		}
		change(kind, "restore", 410)
		f, err := s.Blobs.Open(i.Tenant, item.Digest)
		if err != nil {
			t.Fatal(err)
		}
		paths[kind] = f.Name()
		f.Close()
		if err := os.Chtimes(paths[kind], old, old); err != nil {
			t.Fatal(err)
		}
		if kind != "mod" {
			expected[item.Digest] = true
		}
	}
	for _, digest := range []string{session.Manifest.Digest, set.Manifest.Digest} {
		f, err := s.Blobs.Open(i.Tenant, digest)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if err := os.Chtimes(f.Name(), old, old); err != nil {
			t.Fatal(err)
		}
	}
	job := func(endpoint, key string, body any) string {
		t.Helper()
		w := api("POST", "/api/v1/maintenance/"+endpoint, body, key)
		var result struct{ Job string }
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Job == "" {
			t.Fatal(endpoint, w.Code, w.Body.String())
		}
		stop := repairWorker(t, s, d)
		defer stop()
		waitRepair(t, s, i, result.Job, func(j store.Job) bool { return j.State == "succeeded" })
		return result.Job
	}
	inventory := job("storage-inventories", "go-purge-inventory", map[string]int{"page_size": 100})
	reclaim := map[string]any{"inventory": inventory, "reason": "collect retired module", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "")
	var cas casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cas) != nil || len(cas.Entries) != 0 {
		t.Fatal("export pins lost", w.Code, w.Body.String())
	}
	if bucket {
		for _, item := range plan.Items {
			verify(item.Digest, "200")
		}
		verify(session.Manifest.Digest, "200")
		verify(set.Manifest.Digest, "200")
	}
	cancel := store.GoExportChange{Action: "cancel", ExpectedGeneration: 1, ManifestSHA256: session.Manifest.Digest}
	if w = api("PATCH", sessionPath, cancel, "release-go-pins"); w.Code != 200 {
		t.Fatal("cancel", w.Code, w.Body.String())
	}
	reclaim["inventory"] = job("storage-inventories", "go-set-pinned", map[string]int{"page_size": 100})
	w = api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cas) != nil || len(cas.Entries) != 0 {
		t.Fatal("acknowledged set lost pins", w.Code, w.Body.String())
	}
	if bucket {
		for _, item := range plan.Items {
			verify(item.Digest, "200")
		}
	}
	cancel.ExpectedGeneration, cancel.ManifestSHA256 = 2, set.Manifest.Digest
	if w = api("POST", sets+"/"+set.ID+"/control", cancel, "release-go-set-pins"); w.Code != 200 {
		t.Fatal("cancel set", w.Code, w.Body.String())
	}
	reclaim["inventory"] = job("storage-inventories", "go-purge-released", map[string]int{"page_size": 100})
	w = api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cas) != nil || len(cas.Entries) != 2 {
		t.Fatal("collection", w.Code, w.Body.String())
	}
	for _, entry := range cas.Entries {
		if !expected[entry.Digest] {
			t.Fatal("unexpected or duplicate collection", entry)
		}
		delete(expected, entry.Digest)
	}
	reclaim["dry_run"], reclaim["preview_digest"] = false, cas.Digest
	job("cas-reclamations", "go-purge-collect", reclaim)
	for _, kind := range []string{"info", "zip"} {
		if _, err := os.Stat(paths[kind]); !os.IsNotExist(err) {
			t.Fatal("unreferenced bytes left", kind, err)
		}
	}
	if bucket {
		for _, kind := range []string{"info", "zip"} {
			verify(digests[c.Prefix()+"."+kind], "404")
		}
		verify(session.Manifest.Digest, "200")
		verify(set.Manifest.Digest, "200")
		verify(digests[c.Prefix()+".mod"], "200")
		// Lose only the shared module's local cache file. The live version
		// must still be able to retrieve and verify it from the bucket.
		if err := os.Remove(paths["mod"]); err != nil {
			t.Fatal(err)
		}
	}
	if w := goHTTP(t, s, token, "GET", "/go/"+repo+"/"+next.Prefix()+".mod", nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), shared) {
		t.Fatal("live module lost shared go.mod", w.Code)
	}
}

// A scheduled purge closes the online version. Until a terminal export
// event commits, the worker must still retain all of the package's bytes.
func TestGoScheduledPurgeRetainsBucketUntilWorkerExpiry(t *testing.T) {
	runGoScheduledCollection(t, "resume")
}

func TestGoScheduledCollectionRecoversAfterWorkerDiesRecordingRemoval(t *testing.T) {
	runGoScheduledCollection(t, "worker-loss")
}

func TestGoScheduledCollectionRetriesBucketOutageAfterLocalRemoval(t *testing.T) {
	runGoScheduledCollection(t, "bucket-outage")
}

func TestGoScheduledCollectionCancelsDuringBucketRetry(t *testing.T) {
	runGoScheduledCollection(t, "cancel-bucket-retry")
}

func runGoScheduledCollection(t *testing.T, scenario string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	f := newReclaimProcesses(t, "schema-http")
	d, token := f.database, f.admin
	initial, err := store.Open(ctx, d.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Pool.Close()
	admin, err := initial.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	local, err := blob.New(f.objects, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	s := New(initial, local, "")
	verify, offline, restart := goPurgeBucket(t, s, admin.Tenant, f)
	api := lifecycleHTTP(t, s, token)
	const repo = "scheduled-go"
	const base = "/api/v1/repositories/" + repo
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	c := gomodule.Coordinate{Module: "example.test/Owned/scheduled", Version: "v1.0.0"}
	released := gomodule.Coordinate{Module: "example.test/Owned/released", Version: "v1.1.0"}
	for _, version := range []gomodule.Coordinate{c, released} {
		archive, _ := goPublicationFixture(t, version, version.Module)
		if w := goHTTP(t, s, token, "PUT", "/go/"+repo+"/"+version.Prefix()+".zip", archive); w.Code != 201 {
			t.Fatal("publish", w.Code, w.Body.String())
		}
	}
	// Naming the release ZIP must retain all three required representations.
	releaseBody := map[string]any{"name": "scheduled", "version": "1.0", "artifacts": []map[string]string{{"repository": repo, "path": released.Prefix() + ".zip"}}}
	var release store.Release
	if w := api("POST", "/api/v1/releases", releaseBody, "go-schedule-release"); w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &release) != nil || len(release.Manifest) != 3 {
		t.Fatal("record release", w.Code, w.Body.String())
	}
	retained := map[string]bool{}
	for n, a := range release.Manifest {
		if a.Repository != repo || a.Path != released.Prefix()+[]string{".info", ".mod", ".zip"}[n] {
			t.Fatal("release binding", a.Repository, a.Path)
		}
		retained[a.Digest] = true
	}
	objects := goInventory(t, s, admin, repo)
	if len(objects) != 6 {
		t.Fatal("partial publication", len(objects))
	}
	for _, a := range objects {
		r := store.ArtifactStateRequest{Path: a.Path, Digest: a.Digest, Action: "delete", Reason: "retire before scheduled purge"}
		if w := api("PUT", base+"/artifacts/lifecycle", r, "retire-"+a.Path); w.Code != 200 {
			t.Fatal("retire", w.Code, w.Body.String())
		}
	}
	req := store.GoExportRequest{Repository: repo, Module: c.Module, Version: c.Version, Retired: true, LifetimeSeconds: 3600}
	var session store.GoExportSession
	if w := api("POST", "/api/v1/go/exports", req, "scheduled-snapshot"); w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil || !session.Retired {
		t.Fatal("retired session", w.Code, w.Body.String())
	}
	// Age only this database's retirements and seven local test files.
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if tag, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant=$1 AND repository=$2`, admin.Tenant, repo); err != nil || tag.RowsAffected() != 6 {
		t.Fatal(tag, err)
	}
	old := time.Now().Add(-48 * time.Hour)
	age := func(digest string) string {
		t.Helper()
		f, err := s.Blobs.Open(admin.Tenant, digest)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if err := os.Chtimes(f.Name(), old, old); err != nil {
			t.Fatal(err)
		}
		return f.Name()
	}
	manifestPath := age(session.Manifest.Digest)
	paths := map[string]string{}
	for _, a := range objects {
		paths[a.Digest] = age(a.Digest)
	}
	schedule := store.PurgeScheduleRequest{
		PurgeScheduleSettings: store.PurgeScheduleSettings{IntervalSeconds: 3600, RetiredSeconds: 3600, MaxTargets: 6, Reason: "expire retired modules", Enabled: true},
		AuthorizeFuturePurges: true, RunImmediately: true,
	}
	if w := api("PUT", base+"/purge-schedule", schedule, "schedule-retired-version"); w.Code != 200 {
		t.Fatal("authorize purge", w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	defer stop()
	wait := func(label string, done func() bool) {
		t.Helper()
		for !done() {
			select {
			case <-ctx.Done():
				t.Fatal("waiting for", label)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	wait("purge", func() bool {
		state, err := s.DB.PurgeScheduleOf(ctx, admin, repo)
		if err != nil || state.LastError != "" || !state.Enabled {
			t.Fatal("purge schedule", state, err)
		}
		if state.LastRunAt == nil {
			return false
		}
		// The purge leaves the three files that the release names.
		if state.LastPurged != 3 || state.AuthorizedActor != admin.Actor {
			t.Fatal("scheduled version", state)
		}
		return true
	})
	if len(paths) != 6 || len(retained) != 3 {
		t.Fatal("expected six distinct objects, three retained by release")
	}
	authorize := func(revision int64, key string) {
		t.Helper()
		r := store.CASReclaimScheduleRequest{
			CASReclaimScheduleSettings: store.CASReclaimScheduleSettings{IntervalSeconds: 3600, PageSize: 2, Reason: "reclaim unused objects", Enabled: true},
			ExpectedRevision:           revision, AuthorizeFutureReclamation: true, RunImmediately: true,
		}
		if w := api("PUT", "/api/v1/maintenance/cas-reclamation-schedule", r, key); w.Code != 200 {
			t.Fatal("authorize collection", w.Code, w.Body.String())
		}
	}
	collected := func(revision int64, want int, key string) {
		t.Helper()
		wait(key, func() bool {
			state, err := s.DB.CASReclaimScheduleOf(ctx, admin)
			if err != nil || state.LastError != "" || !state.Enabled {
				t.Fatal("collection schedule", state, err)
			}
			if state.Run <= revision || state.Phase != "idle" {
				return false
			}
			if state.Run != revision+1 || state.LastReclaimed != want || state.LastRunAt == nil || state.NextDueAt == nil || time.Until(*state.NextDueAt) < 50*time.Minute {
				t.Fatal("scheduled collection", state)
			}
			return true
		})
	}
	authorize(0, "while-pinned")
	collected(0, 0, "pinned inventory")
	for digest, p := range paths {
		verify(digest, "200")
		if _, err := os.Stat(p); err != nil {
			t.Fatal("lost pinned local object", err)
		}
	}
	ageGoExport(t, ctx, owner, admin.Tenant, session.ID)
	// The list never reconciles expiry, so only the worker can release pins.
	wait("worker expiry", func() bool {
		rows, _, err := s.DB.GoExports(ctx, admin, 0, 10)
		if err != nil || len(rows) != 1 {
			t.Fatal("list sessions", err)
		}
		v := rows[0]
		if v.State != "expired" {
			return false
		}
		if v.Generation != 2 || v.PayloadPinsRetained || !v.ManifestRetained || v.Manifest != session.Manifest || !v.Retired || v.CreatedSequence != session.CreatedSequence || v.DeliveryVerified {
			t.Fatal("expired receipt", v)
		}
		return true
	})
	stop()
	authorize(1, "after-worker-expiry")
	job := startGoCollectionInventory(t, ctx, s, d.OwnerDSN, admin.Tenant)
	// Resume from the persisted inventory ID with a fresh runtime pool.
	db, err := store.Open(ctx, d.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	var lastRemoval string
	switch scenario {
	case "cancel-bucket-retry":
		lastRemoval = interruptGoBucketRemoval(t, ctx, f, owner, paths, retained, offline, restart, verify)
		state, err := db.CASReclaimScheduleOf(ctx, admin)
		if err != nil || state.Phase != "reclaim" || state.ReclaimJob == "" {
			t.Fatal("lost scheduled job during outage", err)
		}
		id := state.ReclaimJob
		before, err := db.Job(ctx, admin, id)
		if err != nil || before.State != "retry" {
			t.Fatal("expected retry", before.State, err)
		}
		for n := 0; n < 2; n++ {
			w := api("POST", "/api/v1/jobs/"+id+"/cancel", map[string]any{}, "stop-after-outage")
			var pending store.Job
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &pending) != nil || pending.State != "cancel_requested" || !pending.AvailableAt.Equal(before.AvailableAt) || pending.Generation != before.Generation {
				t.Fatal("unconfirmed removal needs cancellation recovery", w.Code, pending.State)
			}
		}
		f.worker()
		wait("cancelled reclaim", func() bool {
			state, err := db.CASReclaimScheduleOf(ctx, admin)
			if err != nil {
				t.Fatal(err)
			}
			if state.Phase != "idle" {
				return false
			}
			if state.LastError != "reclaim_cancelled" || state.LastReclaimed != 0 || state.Run != 2 {
				t.Fatal("wrong cancellation result", state.LastError, state.LastReclaimed)
			}
			return true
		})
		done, err := db.Job(ctx, admin, id)
		var target struct {
			Removing string
			Outcomes []store.CASReclaimOutcome
			Cursor   int
		}
		if err != nil || done.State != "cancelled" || done.Attempts != 2 || json.Unmarshal(done.Target, &target) != nil || target.Cursor != 1 || target.Removing != "" || len(target.Outcomes) != 1 || target.Outcomes[0].Digest != lastRemoval || target.Outcomes[0].Result != "absent_after_intent" {
			t.Fatal("expected one confirmed outcome before cancellation", done.State, done.Attempts, err)
		}
		var count int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events WHERE payload::jsonb->>'kind'='storage.cas.reclaimed' AND payload::jsonb->'data'->>'digest'=$1`, lastRemoval).Scan(&count); err != nil || count != 1 {
			t.Fatal("interrupted deletion journal", count, err)
		}
	case "bucket-outage":
		interrupted := interruptGoBucketRemoval(t, ctx, f, owner, paths, retained, offline, restart, verify)
		f.worker()
		collected(1, 2, "collection after bucket outage")
		checkGoRemovalRecovery(t, ctx, owner, interrupted, paths, retained)
	case "worker-loss":
		interrupted := killAfterGoRemoval(t, ctx, f, owner, paths, retained, verify)
		// Let the original lease expire naturally. Only the two new
		// removals count toward LastReclaimed.
		next := f.worker()
		defer stopProcess(t, next)
		collected(1, 2, "collection after abrupt worker loss")
		checkGoRemovalRecovery(t, ctx, owner, interrupted, paths, retained)
	case "resume":
		replacement := New(db, s.Blobs, "")
		finish := repairWorker(t, replacement, d)
		defer finish()
		collected(1, 3, "resumed collection")
	default:
		t.Fatal("unknown scenario", scenario)
	}
	if completed, err := db.Job(ctx, admin, job); err != nil || completed.State != "succeeded" {
		t.Fatal("original inventory job", completed.State, err)
	}
	for digest, p := range paths {
		if retained[digest] || lastRemoval != "" && digest != lastRemoval {
			verify(digest, "200")
			b, err := os.ReadFile(p)
			if err != nil || crypt.Digest(b) != digest {
				t.Fatal("retained object missing or changed", err)
			}
			continue
		}
		verify(digest, "404")
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("unreferenced local object remains", err)
		}
	}
	verify(session.Manifest.Digest, "200")
	if b, err := os.ReadFile(manifestPath); err != nil || crypt.Digest(b) != session.Manifest.Digest {
		t.Fatal("lost or changed historical manifest", err)
	}
}

// Stop at a committed boundary without racing the polling worker. A different
// worker must be able to resume exactly this inventory on the next poll.
func startGoCollectionInventory(t *testing.T, ctx context.Context, s *Server, ownerDSN, tenant string) string {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, ownerDSN, tenant, "initial-inventory-worker", "worker", token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	wi, err := s.DB.AuthenticateWorker(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.DB.AdvanceCASReclaimSchedule(ctx, wi, func() (string, blob.JournalCheckpoints, error) {
		root, err := s.Blobs.InventoryRoot(tenant)
		if err != nil {
			return "", blob.JournalCheckpoints{}, err
		}
		checks, err := s.Blobs.JournalCheckpoints(tenant, root)
		return root, checks, err
	})
	if err != nil || run.State != "inventory_started" || run.Job == "" || run.Run != 2 {
		t.Fatal("begin inventory", run, err)
	}
	return run.Job
}

// Hold the first result event in this disposable database. By the time the
// worker reaches the insert it has committed its exact intent and deleted
// both copies. Killing it here loses only the uncommitted result.
func killAfterGoRemoval(t *testing.T, ctx context.Context, f *reclaimProcesses, owner *pgx.Conn, paths map[string]string, retained map[string]bool, verify func(string, string)) string {
	t.Helper()
	if _, err := owner.Exec(ctx, `
 CREATE FUNCTION cratectl.test_pause_reclaim_result() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_advisory_xact_lock(7391,38443);
  RETURN NEW;
 END $$;
 CREATE TRIGGER test_pause_reclaim_result BEFORE INSERT ON cratectl.events FOR EACH ROW
 WHEN (NEW.payload::jsonb->>'kind'='storage.cas.reclaimed')
 EXECUTE FUNCTION cratectl.test_pause_reclaim_result();
 SELECT pg_advisory_lock(7391,38443)`); err != nil {
		t.Fatal(err)
	}
	child := f.worker()
	waitGoRemovalGate(t, ctx, owner)
	var digest string
	if err := owner.QueryRow(ctx, `SELECT payload->>'removing' FROM cratectl.jobs WHERE kind='storage.cas_reclaim' AND state='running'`).Scan(&digest); err != nil || paths[digest] == "" || retained[digest] {
		t.Fatal("uncommitted or unexpected removal intent", err)
	}
	if _, err := os.Stat(paths[digest]); !os.IsNotExist(err) {
		t.Fatal("worker had not removed local object", err)
	}
	verify(digest, "404")
	stopProcess(t, child)
	releaseGoRemovalGate(t, ctx, owner)
	// The interrupted write must roll back before the replacement starts.
	if _, err := owner.Exec(ctx, "DROP TRIGGER test_pause_reclaim_result ON cratectl.events"); err != nil {
		t.Fatal(err)
	}
	requireNoGoRemovalEvents(t, ctx, owner)
	return digest
}

func waitGoRemovalGate(t *testing.T, ctx context.Context, owner *pgx.Conn) {
	t.Helper()
	for {
		var blocked bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype='advisory'
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND classid=7391 AND objid=38443 AND objsubid=2 AND NOT granted)`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("worker never reached the removal gate")
		}
	}
}

func releaseGoRemovalGate(t *testing.T, ctx context.Context, owner *pgx.Conn) {
	t.Helper()
	var released bool
	if err := owner.QueryRow(ctx, "SELECT pg_advisory_unlock(7391,38443)").Scan(&released); err != nil || !released {
		t.Fatal("release removal gate", err)
	}
}

func requireNoGoRemovalEvents(t *testing.T, ctx context.Context, owner *pgx.Conn) {
	t.Helper()
	var committed int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events WHERE payload::jsonb->>'kind'='storage.cas.reclaimed'`).Scan(&committed); err != nil || committed != 0 {
		t.Fatal("unexpected committed result", committed, err)
	}
}

// Pause the first intent before commit so the worker can check the bucket
// during startup, but cannot reach it when deleting the first object.
func interruptGoBucketRemoval(t *testing.T, ctx context.Context, f *reclaimProcesses, owner *pgx.Conn, paths map[string]string, retained map[string]bool, offline, restart func(), verify func(string, string)) string {
	t.Helper()
	if _, err := owner.Exec(ctx, `
 CREATE FUNCTION cratectl.test_pause_reclaim_intent() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_advisory_xact_lock(7391,38443);
  RETURN NEW;
 END $$;
 CREATE TRIGGER test_pause_reclaim_intent BEFORE UPDATE OF payload ON cratectl.jobs FOR EACH ROW
 WHEN (NEW.kind='storage.cas_reclaim' AND NEW.payload->>'removing' IS NOT NULL)
 EXECUTE FUNCTION cratectl.test_pause_reclaim_intent();
 SELECT pg_advisory_lock(7391,38443)`); err != nil {
		t.Fatal(err)
	}
	child := f.worker()
	waitGoRemovalGate(t, ctx, owner)
	offline()
	releaseGoRemovalGate(t, ctx, owner)
	var digest string
	for {
		var state, code string
		var attempts, outcomes int
		var backoff bool
		if err := owner.QueryRow(ctx, `SELECT state,last_error,attempts,coalesce(payload->>'removing',''),jsonb_array_length(payload->'outcomes'),
			available_at-updated_at >= interval '4 seconds' AND lease_token='' AND lease_until='epoch' AND finished_at IS NULL
			FROM cratectl.jobs WHERE kind='storage.cas_reclaim'`).Scan(&state, &code, &attempts, &digest, &outcomes, &backoff); err != nil {
			t.Fatal(err)
		}
		if attempts != 1 || outcomes != 0 || state != "running" && state != "retry" {
			t.Fatal("expected durable retry on first deletion failure", state, code, attempts, outcomes)
		}
		if state == "retry" {
			if code != "reclaim_attempt_unconfirmed" || !backoff || paths[digest] == "" || retained[digest] {
				t.Fatal("invalid retry or lost intent", code, backoff)
			}
			break
		}
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("no durable retry after bucket outage")
		}
	}
	stopProcess(t, child)
	requireNoGoRemovalEvents(t, ctx, owner)
	var retries int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events e JOIN cratectl.jobs j
 ON e.tenant=j.tenant AND e.payload::jsonb->'data'->>'job'=j.sequence::text||':'||j.task
 WHERE j.kind='storage.cas_reclaim' AND e.payload::jsonb->>'kind'='job.retry'`).Scan(&retries); err != nil || retries != 1 {
		t.Fatal("retry must be journalled once", retries, err)
	}
	if _, err := os.Stat(paths[digest]); !os.IsNotExist(err) {
		t.Fatal("local copy should be gone before the failed bucket deletion", err)
	}
	if _, err := owner.Exec(ctx, "DROP TRIGGER test_pause_reclaim_intent ON cratectl.jobs"); err != nil {
		t.Fatal(err)
	}
	restart()
	for d, p := range paths {
		verify(d, "200")
		if d != digest {
			if b, err := os.ReadFile(p); err != nil || crypt.Digest(b) != d {
				t.Fatal("unexpected second removal or change during outage", err)
			}
		}
	}
	return digest
}

func checkGoRemovalRecovery(t *testing.T, ctx context.Context, owner *pgx.Conn, interrupted string, paths map[string]string, retained map[string]bool) {
	t.Helper()
	var raw []byte
	if err := owner.QueryRow(ctx, `SELECT payload->'outcomes' FROM cratectl.jobs WHERE kind='storage.cas_reclaim' AND state='succeeded'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var outcomes []store.CASReclaimOutcome
	if err := json.Unmarshal(raw, &outcomes); err != nil || len(outcomes) != 3 {
		t.Fatal("unexpected outcome count", len(outcomes), err)
	}
	seen := map[string]bool{}
	for n, o := range outcomes {
		want := "removed"
		if n == 0 {
			want = "absent_after_intent"
		}
		if (o.Digest == interrupted) != (n == 0) || o.Result != want || paths[o.Digest] == "" || retained[o.Digest] || seen[o.Digest] {
			t.Fatal("unexpected recovery outcome", n, o.Result)
		}
		seen[o.Digest] = true
	}
	var events int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.events WHERE payload::jsonb->>'kind'='storage.cas.reclaimed'`).Scan(&events); err != nil || events != 3 {
		t.Fatal("reclaimed events", events, err)
	}
}
