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

// Physical collection of container images with stock ORAS (ADR 0244). Two
// images share a layer and an index names both. A purge takes the deleted index
// first, then the image only it named, and at last the layer nothing names any
// more, each in its own reviewed step, while the shared layer, the kept image, a
// held layer and a push still under way are left alone. CAS reclamation then
// removes exactly those bytes. The layer can be pushed again; the purged image
// cannot.
func TestPurgeCollectsImagesAndUnnamedLayersWithStockORAS(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	s, d, token, i := schemaServer(t)
	ctx := t.Context()
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	api := lifecycleHTTP(t, s, token)
	const repo = "purge-images"
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": repo, "format": "oci"}, "create-"+repo); w.Code != 201 {
		t.Fatal("create", w.Code, w.Body.String())
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	s.PublicURL = server.URL
	host := strings.TrimPrefix(server.URL, "http://") + "/" + repo + "/app"

	layers := map[string][]byte{}
	for _, name := range []string{"base", "one", "two", "three", "held", "waiting"} {
		layers[name] = []byte(strings.Repeat("the "+name+" layer\n", 2000))
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		for name, body := range layers {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
				t.Fatal(err)
			}
		}
		limited, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(limited, oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "DOCKER_CONFIG=" + filepath.Join(dir, "docker"), "NO_PROXY=*", "no_proxy=*"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := run(args...); err != nil {
			t.Fatal("oras", args, err, out)
		}
	}
	// Reproducible annotations let the same image be pushed again later.
	push := func(tag string, names ...string) []string {
		args := []string{"push", host + ":" + tag, "--annotation", "org.opencontainers.image.created=2026-12-24T00:00:00Z"}
		for _, name := range names {
			args = append(args, name+":text/plain")
		}
		return args
	}
	digest := func(tag string) string {
		t.Helper()
		out, err := run("resolve", host+":"+tag)
		if err != nil {
			t.Fatal("oras resolve", tag, err, out)
		}
		return strings.TrimSpace(out[strings.LastIndex(out, "sha256:")+len("sha256:"):])
	}
	pull := func(why, tag string, names ...string) {
		t.Helper()
		dir := t.TempDir()
		if out, err := run("pull", host+":"+tag, "--output", dir); err != nil {
			t.Fatal(why, err, out)
		}
		for _, name := range names {
			if !bytes.Equal(mustRead(t, filepath.Join(dir, name)), layers[name]) {
				t.Fatal(why, "wrong bytes for", name)
			}
		}
	}
	must(push("1", "base", "one")...)
	must(push("2", "base", "two")...)
	must("manifest", "index", "create", host+":all", "1", "2")
	first, second, index := digest("1"), digest("2"), digest("all")
	for _, name := range []string{"held", "waiting"} {
		must("blob", "push", host+"@sha256:"+crypt.Digest(layers[name]), name)
	}

	manifestPath := func(digest string) string { return "app/manifests/sha256:" + digest }
	layerPath := func(name string) string { return "app/blobs/sha256:" + crypt.Digest(layers[name]) }
	change := func(path, action string) {
		t.Helper()
		state, err := s.DB.ArtifactState(ctx, i, repo, path)
		if err != nil {
			t.Fatal(path, err)
		}
		input := store.ArtifactStateRequest{Path: path, Digest: path[strings.LastIndex(path, ":")+1:], Action: action, ExpectedRevision: state.Revision, Reason: "image journey " + action}
		if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", input, action+path); w.Code != 200 {
			t.Fatal(action, path, w.Code, w.Body.String())
		}
	}
	change(layerPath("held"), "hold")
	for _, digest := range []string{index, first} {
		must("manifest", "delete", "--force", host+"@sha256:"+digest)
	}
	// age makes everything but the layer of the unfinished push old.
	age := func(statement string) {
		t.Helper()
		if _, err := owner.Exec(ctx, statement, i.Tenant, repo, layerPath("waiting")); err != nil {
			t.Fatal(err)
		}
	}
	age(`UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 days' WHERE tenant=$1 AND repository=$2 AND path<>$3`)
	age(`UPDATE cratectl.artifacts SET created_at=created_at-interval '2 days' WHERE tenant=$1 AND repository=$2 AND path<>$3`)

	request := func(apply string) map[string]any {
		body := map[string]any{"retired_seconds": 3600, "max_targets": 100, "reason": "Collect deleted images", "dry_run": apply == ""}
		if apply != "" {
			body["preview_digest"] = apply
		}
		return body
	}
	preview := func() (plan store.PurgePlan) {
		t.Helper()
		w := api("POST", "/api/v1/repositories/"+repo+"/purges", request(""), "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
			t.Fatal("preview", w.Code, w.Body.String())
		}
		return plan
	}
	purge := func(step string, skipped map[string]int, want ...string) {
		t.Helper()
		plan := preview()
		var paths []string
		for _, item := range plan.Items {
			paths = append(paths, item.Path)
			if item.Unnamed != strings.Contains(item.Path, "/blobs/") {
				t.Fatal(step, "layer and image are confused", item)
			}
		}
		slices.Sort(want)
		slices.Sort(paths)
		if !slices.Equal(paths, want) {
			t.Fatal(step, "selected", paths, "want", want, plan.Skipped)
		}
		for reason, count := range skipped {
			if plan.Skipped[reason] != count {
				t.Fatal(step, "skipped", plan.Skipped, "want", skipped)
			}
		}
		if len(want) == 0 {
			return
		}
		if w := api("POST", "/api/v1/repositories/"+repo+"/purges", request(plan.Digest), "purge-"+step); w.Code != 200 {
			t.Fatal(step, "apply", w.Code, w.Body.String())
		}
	}
	purge("index", map[string]int{"referenced": 1, "held": 1, "recent": 1}, manifestPath(index))
	stale := preview()
	purge("image", map[string]int{"referenced": 0}, manifestPath(first))
	if w := api("POST", "/api/v1/repositories/"+repo+"/purges", request(stale.Digest), "purge-stale"); w.Code != 409 {
		t.Fatal("a stale preview was applied", w.Code, w.Body.String())
	}
	usage := func() store.RepositoryUsage {
		t.Helper()
		out, err := s.DB.RepositoryUsageOf(ctx, i, repo)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := usage()
	purge("layer", map[string]int{"held": 1, "recent": 1}, layerPath("one"))
	if after := usage(); after.Artifacts != before.Artifacts-1 || after.Bytes != before.Bytes-int64(len(layers["one"])) {
		t.Fatal("a purge did not free the quota", before, after)
	}
	purge("nothing", map[string]int{"held": 1, "recent": 1})
	pull("the kept image", "2", "base", "two")

	// Only the purged bytes are collected.
	collected := []string{index, first, crypt.Digest(layers["one"])}
	kept := []string{second, crypt.Digest(layers["base"]), crypt.Digest(layers["two"]), crypt.Digest(layers["held"]), crypt.Digest(layers["waiting"])}
	paths := map[string]string{}
	old := time.Now().Add(-48 * time.Hour)
	for _, digest := range append(slices.Clone(collected), kept...) {
		paths[digest] = mustObject(t, s, i.Tenant, digest)
		if err := os.Chtimes(paths[digest], old, old); err != nil {
			t.Fatal(err)
		}
	}
	job := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var admitted struct {
			Job string `json:"job"`
		}
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
			t.Fatal("admission", w.Code, w.Body.String())
		}
		stop := repairWorker(t, s, d)
		waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
		stop()
		return admitted.Job
	}
	inventory := job(api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "image-inventory"))
	reclaim := map[string]any{"inventory": inventory, "reason": "collect purged images", "dry_run": true}
	w := api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "")
	var plan casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
		t.Fatal("reclamation preview", w.Code, w.Body.String())
	}
	var chosen []string
	for _, entry := range plan.Entries {
		chosen = append(chosen, entry.Digest)
	}
	slices.Sort(chosen)
	slices.Sort(collected)
	if !slices.Equal(chosen, collected) {
		t.Fatal("reclamation selected", chosen, "want", collected)
	}
	reclaim["dry_run"], reclaim["preview_digest"] = false, plan.Digest
	job(api("POST", "/api/v1/maintenance/cas-reclamations", reclaim, "image-reclaim"))
	for _, digest := range collected {
		if _, err := os.Stat(paths[digest]); !os.IsNotExist(err) {
			t.Fatal("purged bytes remain", digest, err)
		}
	}
	for _, digest := range kept {
		if _, err := os.Stat(paths[digest]); err != nil {
			t.Fatal("kept bytes were removed", digest, err)
		}
	}
	pull("the kept image after collection", "2", "base", "two")

	// A sweep expects bytes only where there must be some.
	if w := api("POST", "/api/v1/maintenance/integrity-sweeps", map[string]any{"repository": repo}, "image-sweep"); w.Code != 202 {
		t.Fatal("sweep", w.Code, w.Body.String())
	} else {
		job(w)
	}
	var damaged int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM cratectl.integrity_observations WHERE tenant=$1 AND status<>'verified'`, i.Tenant).Scan(&damaged); err != nil || damaged != 0 {
		t.Fatal("a sweep missed collected bytes", damaged, err)
	}

	// The collected layer is stored again with a new image, and stays.
	must(push("3", "one", "three")...)
	pull("a new image with the collected layer", "3", "one", "three")
	if state, err := s.DB.ArtifactState(ctx, i, repo, layerPath("one")); err != nil || state.Deleted || state.Purged {
		t.Fatal("the layer did not reopen", state, err)
	}
	if out, err := run(push("1", "base", "one")...); err == nil {
		t.Fatal("a purged image was published again", out)
	}
	purge("after the new push", map[string]int{"held": 1})
	change(layerPath("held"), "release_hold")
}

func mustObject(t *testing.T, s *Server, tenant, digest string) string {
	t.Helper()
	f, err := s.Blobs.Open(tenant, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return f.Name()
}
