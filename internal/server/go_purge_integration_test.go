//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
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
func goPurgeBucket(t *testing.T, s *Server, tenant string) func(string, string) {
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
	endpoint, stop := objectStoreGatewayAt(t, "127.0.0.1:38443", access, secret)
	t.Cleanup(stop)
	if code, _ := s3curl(t, access, secret, "--request", "PUT", endpoint+"/"+bucket); code != "200" {
		t.Fatal("create bucket", code)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: bucket, Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs.SetRemote(remote, nil)
	return func(digest, want string) {
		t.Helper()
		code, body := s3curl(t, access, secret, endpoint+"/"+bucket+"/"+remote.Key(tenant, digest))
		if code != want || code == "200" && crypt.Digest([]byte(body)) != digest {
			t.Fatal("bucket content", digest, code, "want", want)
		}
	}
}

func testGoPurge(t *testing.T, bucket bool) {
	s, d, token, i := schemaServer(t)
	var verify func(string, string)
	if bucket {
		verify = goPurgeBucket(t, s, i.Tenant)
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
