//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
)

// retainNewest applies retention to a hosted repository as an operator
// would (ADR 0155): every artifact is made an hour old, a policy keeping
// the newest keep versions of each package is configured, its preview is
// approved and run, and a worker executes the run. It returns the plan's
// items by path and the run's progress.
func retainNewest(t *testing.T, s *Server, ownerDSN, adminToken string, admin store.Identity, repo string, keep int) (map[string]store.RetentionItem, map[string]any) {
	t.Helper()
	return retainWith(t, s, ownerDSN, adminToken, admin, repo, store.RetentionSettings{MinAgeSeconds: 60, KeepLast: keep, Enabled: true, Reason: "Keep the newest versions of each package"})
}

// retainWith applies retention with the given policy settings.
func retainWith(t *testing.T, s *Server, ownerDSN, adminToken string, admin store.Identity, repo string, settings store.RetentionSettings) (map[string]store.RetentionItem, map[string]any) {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=created_at-interval '1 hour' WHERE tenant=$1 AND repository=$2`, admin.Tenant, repo); err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, s, adminToken)
	policy := "/api/v1/repositories/" + repo + "/retention-policies/newest"
	input := store.RetentionPolicyRequest{RetentionSettings: settings}
	if w := api("PUT", policy, input, "retention-policy-"+repo); w.Code != 200 {
		t.Fatal("retention policy", repo, w.Code, w.Body.String())
	}
	run := store.RetentionRequest{ExpectedRevision: 1, Reason: "Retire superseded versions", DryRun: true}
	preview := api("POST", policy+"/runs", run, "")
	var plan store.RetentionPlan
	if preview.Code != 200 || json.Unmarshal(preview.Body.Bytes(), &plan) != nil {
		t.Fatal("retention preview", repo, preview.Code, preview.Body.String())
	}
	items := map[string]store.RetentionItem{}
	for _, item := range plan.Items {
		items[item.Path] = item
	}
	run.DryRun, run.EvaluatedAt, run.PreviewDigest = false, &plan.EvaluatedAt, plan.Digest
	admitted := api("POST", policy+"/runs", run, "retention-run-"+repo)
	var job struct {
		Job string `json:"job"`
	}
	if admitted.Code != 202 || json.Unmarshal(admitted.Body.Bytes(), &job) != nil {
		t.Fatal("retention run", repo, admitted.Code, admitted.Body.String())
	}
	workerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, ownerDSN, admin.Tenant, "retention-worker-"+repo, "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := s.DB.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	options := worker.Options{Name: "retention-" + repo, Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
		Lease: 3 * time.Second, Poll: 10 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20}
	options.Notice = func(n worker.Notice) {
		if n.Job == job.Job && n.State == "succeeded" {
			cancel()
		}
	}
	stop := time.AfterFunc(30*time.Second, cancel)
	defer stop.Stop()
	if err := worker.Run(work, s.DB, s.Blobs, options); err != nil {
		t.Fatal(err)
	}
	progress, err := s.DB.RetentionRun(ctx, admin, job.Job)
	if err != nil || progress["all_targets_processed"] != true {
		t.Fatal("retention progress", repo, progress, err)
	}
	return items, progress
}

// restoreRetired restores one version retention retired.
func restoreRetired(t *testing.T, s *Server, adminToken, repo string, item store.RetentionItem) {
	t.Helper()
	state, err := s.DB.ArtifactState(context.Background(), mustIdentity(t, s, adminToken), repo, item.Path)
	if err != nil || !state.Deleted {
		t.Fatal("retired state", item.Path, state, err)
	}
	input := store.ArtifactStateRequest{Path: item.Path, Digest: item.Digest, Action: "restore", ExpectedRevision: state.Revision, Reason: "Return a retired version"}
	if w := lifecycleHTTP(t, s, adminToken)("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", input, "restore-"+item.Digest[:12]); w.Code != 200 {
		t.Fatal("restore", item.Path, w.Code, w.Body.String())
	}
}

func mustIdentity(t *testing.T, s *Server, token string) store.Identity {
	t.Helper()
	i, err := s.DB.Authenticate(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// retainOnSchedule retires superseded versions without a reviewed run: it
// makes every artifact an hour older, configures a policy keeping the
// newest keep versions and an approved schedule that runs at once, runs a
// worker until the scheduled run succeeds and returns the run's progress.
func retainOnSchedule(t *testing.T, s *Server, ownerDSN, adminToken string, admin store.Identity, repo string, keep int) map[string]any {
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=created_at-interval '1 hour' WHERE tenant=$1 AND repository=$2`, admin.Tenant, repo); err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, s, adminToken)
	policy := "/api/v1/repositories/" + repo + "/retention-policies/scheduled"
	settings := store.RetentionSettings{MinAgeSeconds: 60, KeepLast: keep, Enabled: true, Reason: "Keep the newest versions on a schedule"}
	if w := api("PUT", policy, store.RetentionPolicyRequest{RetentionSettings: settings}, "scheduled-policy-"+repo); w.Code != 200 {
		t.Fatal("scheduled retention policy", repo, w.Code, w.Body.String())
	}
	schedule := store.RetentionScheduleRequest{RetentionScheduleSettings: store.RetentionScheduleSettings{IntervalSeconds: 3600, MaxTargets: 100, Enabled: true,
		Reason: "Approve future retirement of superseded versions"}, ExpectedPolicyRevision: 1, AuthorizeFutureRetirements: true, RunImmediately: true, DryRun: true}
	if w := api("PUT", policy+"/schedule", schedule, ""); w.Code != 200 {
		t.Fatal("schedule preview", repo, w.Code, w.Body.String())
	}
	schedule.DryRun = false
	if w := api("PUT", policy+"/schedule", schedule, "scheduled-approval-"+repo); w.Code != 201 {
		t.Fatal("schedule approval", repo, w.Code, w.Body.String())
	}
	workerToken, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, ownerDSN, admin.Tenant, "scheduled-worker-"+repo, "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	identity, err := s.DB.AuthenticateWorker(ctx, workerToken)
	if err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	options := worker.Options{Name: "scheduled-" + repo, Identities: []store.WorkerIdentity{identity}, EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1,
		Lease: 3 * time.Second, Poll: 10 * time.Millisecond, Timeout: 5 * time.Second, MaxObjectBytes: 1 << 20, MaxEventBytes: 1 << 20}
	options.Notice = func(n worker.Notice) {
		if n.Queue == "maintenance" && (n.State == "succeeded" || n.State == "failed") {
			cancel()
		}
	}
	stop := time.AfterFunc(30*time.Second, cancel)
	defer stop.Stop()
	if err := worker.Run(work, s.DB, s.Blobs, options); err != nil {
		t.Fatal(err)
	}
	current, err := s.DB.RetentionSchedule(ctx, admin, repo, "scheduled")
	if err != nil || current.LastJob == "" {
		t.Fatal("the worker admitted no scheduled run", repo, err)
	}
	detail, err := s.DB.RetentionRun(ctx, admin, current.LastJob)
	if err != nil {
		t.Fatal(err)
	}
	if job, _ := detail["job"].(store.Job); job.State != "succeeded" || detail["plan"].(store.RetentionPlan).Schedule == nil || detail["all_targets_processed"] != true {
		t.Fatal("scheduled retention run", repo, detail)
	}
	return detail
}

// retainNewestThroughProcesses applies retention as retainNewest does, but
// through the stock cratectl CLI against the separate daemon process, with
// a separate worker process executing the approved run. JSON numbers in
// the returned progress are float64.
func retainNewestThroughProcesses(f *reclaimProcesses, tenant, repo string, keep int) (map[string]store.RetentionItem, map[string]any) {
	t := f.t
	t.Helper()
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if _, err := owner.Exec(ctx, `UPDATE cratectl.artifacts SET created_at=created_at-interval '1 hour' WHERE tenant=$1 AND repository=$2`, tenant, repo); err != nil {
		t.Fatal(err)
	}
	policy := "/api/v1/repositories/" + repo + "/retention-policies/newest"
	settings := store.RetentionSettings{MinAgeSeconds: 60, KeepLast: keep, Enabled: true, Reason: "Keep the newest versions of each package"}
	if code, raw := f.request("PUT", policy, "retention-policy-"+repo, store.RetentionPolicyRequest{RetentionSettings: settings}); code != 0 {
		t.Fatal("retention policy", repo, string(raw))
	}
	run := store.RetentionRequest{ExpectedRevision: 1, Reason: "Retire superseded versions", DryRun: true}
	code, raw := f.request("POST", policy+"/runs", "", run)
	var plan store.RetentionPlan
	if code != 0 || json.Unmarshal(raw, &plan) != nil {
		t.Fatal("retention preview", repo, string(raw))
	}
	items := map[string]store.RetentionItem{}
	for _, item := range plan.Items {
		items[item.Path] = item
	}
	run.DryRun, run.EvaluatedAt, run.PreviewDigest = false, &plan.EvaluatedAt, plan.Digest
	code, raw = f.request("POST", policy+"/runs", "retention-run-"+repo, run)
	if code != 0 {
		t.Fatal("retention run", repo, string(raw))
	}
	job := f.job(raw)
	f.worker()
	f.wait(job)
	code, raw = f.request("GET", "/api/v1/maintenance/retention-runs/"+job, "", nil)
	var progress map[string]any
	if code != 0 || json.Unmarshal(raw, &progress) != nil || progress["all_targets_processed"] != true {
		t.Fatal("retention progress", repo, string(raw))
	}
	return items, progress
}

// restoreThroughProcesses restores one retired version through the CLI.
func restoreThroughProcesses(f *reclaimProcesses, repo string, item store.RetentionItem) {
	t := f.t
	t.Helper()
	endpoint := "/api/v1/repositories/" + repo + "/artifacts/lifecycle"
	code, raw := f.request("GET", endpoint+"?path="+url.QueryEscape(item.Path), "", nil)
	var state store.ArtifactState
	if code != 0 || json.Unmarshal(raw, &state) != nil || !state.Deleted {
		t.Fatal("retired state", item.Path, string(raw))
	}
	input := store.ArtifactStateRequest{Path: item.Path, Digest: item.Digest, Action: "restore", ExpectedRevision: state.Revision, Reason: "Return a retired version"}
	if code, raw := f.request("PUT", endpoint, "restore-"+item.Digest[:12], input); code != 0 {
		t.Fatal("restore", item.Path, string(raw))
	}
}
