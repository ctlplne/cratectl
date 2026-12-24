//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// hostedLifecycle takes a hosted repository through retirement, restore and
// collection. Use distinct objects for every file.
type hostedLifecycle struct {
	tenant, format, repo string
	// loopback serves plain HTTP, for clients that accept it.
	loopback bool
	// publish stores every version, the previous ones first, because the
	// first upload of a version determines its retention rank. It returns the
	// files by path and the paths of the previous versions.
	publish func() (files map[string][]byte, old []string)
	// route is what a file's address has before its path, if it is that simple.
	route string
	// held names the files of one previous version. A hold on the first must
	// keep them all.
	held []string
	// check verifies the current versions with a client at every stage and
	// asks for the previous ones from a fresh cache.
	check func(stage string, visible bool, reader string)
}

// Exercise the same authenticated HTTP, CLI and worker paths across hosted
// formats, publishing with stock curl. held names the files of one previous
// version, which a hold on the first of them keeps.
func exerciseHostedLifecycle(f *reclaimProcesses, tenant, format, repo string, files map[string][]byte, old, held []string, check func(stage string, visible bool, reader string)) {
	t := f.t
	t.Helper()
	prefix := "/" + format + "/" + repo + "/"
	if format == store.AgentPluginsFormat {
		prefix = "/artifactory/" + repo + "/"
	}
	if format == store.VSIXFormat {
		prefix = "/vscode/" + repo + "/"
	}
	hostedLifecycle{tenant: tenant, format: format, repo: repo, route: prefix, held: held, check: check, publish: func() (map[string][]byte, []string) {
		publishWithCurl(f, prefix, files, old)
		return files, old
	}}.run(f)
}

func publishWithCurl(f *reclaimProcesses, prefix string, files map[string][]byte, old []string) {
	t := f.t
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl required", err)
	}
	header := filepath.Join(f.private, "publish.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+f.admin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Publish previous versions first, regardless of Go map iteration.
	ordered := slices.Clone(old)
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if !slices.Contains(old, path) {
			ordered = append(ordered, path)
		}
	}
	for _, target := range ordered {
		src := filepath.Join(f.private, "archive")
		if err := os.WriteFile(src, files[target], 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--max-time", "15", "--output", "/dev/null", "--write-out", "%{http_code}", "--header", "@" + header, "--upload-file", src, f.url() + prefix + target}
		if f.ca != "" {
			args = append(args, "--cacert", f.ca)
		}
		cmd := exec.CommandContext(t.Context(), curl, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}
		if code, err := cmd.Output(); err != nil || string(code) != "201" {
			t.Fatal("curl publish", target, string(code), err)
		}
	}
}

func (l hostedLifecycle) run(f *reclaimProcesses) {
	t := f.t
	t.Helper()
	serve := f.serveTLS
	if l.loopback {
		serve = f.serve
	}
	first := serve(l.format + "-first")
	if code, raw := f.request("POST", "/api/v1/repositories", "create-"+l.format+"-lifecycle", store.Repository{Name: l.repo, Format: l.format, Mode: "hosted", Access: "tenant"}); code != 0 {
		t.Fatal("create", string(raw))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(t.Context(), f.database.OwnerDSN, l.tenant, l.format+"-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	files, old := l.publish()
	verify := func(stage string, visible bool) {
		t.Helper()
		if l.route != "" {
			for _, path := range old {
				code, data := f.hosted("GET", l.route+path, nil)
				if (visible && (code != 200 || !bytes.Equal(data, files[path]))) || (!visible && code != 404) {
					t.Fatal(stage, path, code)
				}
			}
		}
		l.check(stage, visible, reader)
	}
	verify("published", true)
	items, progress := retainNewestThroughProcesses(f, l.tenant, l.repo, 1)
	if progress["retired"] != float64(len(old)) {
		t.Fatal("manual retention", progress)
	}
	verify("retired", false)
	for path, data := range files {
		want := "newest"
		if slices.Contains(old, path) {
			want = "eligible"
		}
		if items[path].Status != want || items[path].Digest != crypt.Digest(data) {
			t.Fatal("unexpected retention plan", path, items[path])
		}
	}
	for _, p := range old {
		restoreThroughProcesses(f, l.repo, items[p])
	}
	if len(l.held) > 0 {
		if raw, held := lifecycleThroughProcesses(f, l.repo, l.held[0], "hold"); !held {
			t.Fatal("hold", string(raw))
		}
	}
	stopProcess(t, first)
	serve(l.format + "-restarted")
	verify("restored after restart", true)
	if len(l.held) > 0 {
		l.holdKeepsVersion(f, old)
	}
	scheduleHostedRetention(t, f, "/api/v1/repositories/"+l.repo+"/retention-policies/newest/schedule", len(old))
	verify("scheduled retirement", false)
	collectHostedVersion(t, f, l.tenant, l.repo, files, old)
	verify("collected", false)
}

// holdKeepsVersion checks after a restart that a held file cannot be deleted
// and that retention keeps every file of its version, and releases the hold.
func (l hostedLifecycle) holdKeepsVersion(f *reclaimProcesses, old []string) {
	t := f.t
	t.Helper()
	if raw, deleted := lifecycleThroughProcesses(f, l.repo, l.held[0], "delete"); deleted || !bytes.Contains(raw, []byte(`"artifact_held"`)) {
		t.Fatal("a held file was deleted", string(raw))
	}
	code, raw := f.request("POST", "/api/v1/repositories/"+l.repo+"/retention-policies/newest/runs", "", store.RetentionRequest{ExpectedRevision: 1, Reason: "Preview beside a hold", DryRun: true})
	var plan store.RetentionPlan
	if code != 0 || json.Unmarshal(raw, &plan) != nil {
		t.Fatal("preview beside a hold", string(raw))
	}
	for _, item := range plan.Items {
		want := "newest"
		if slices.Contains(l.held, item.Path) {
			want = "held"
		} else if slices.Contains(old, item.Path) {
			want = "eligible"
		}
		if item.Status != want {
			t.Fatal("plan beside a hold", item.Path, item.Status, "want", want)
		}
	}
	if raw, released := lifecycleThroughProcesses(f, l.repo, l.held[0], "release_hold"); !released {
		t.Fatal("release the hold", string(raw))
	}
}

// lifecycleThroughProcesses changes one path at its current revision through
// the CLI and reports whether the change was accepted.
func lifecycleThroughProcesses(f *reclaimProcesses, repo, path, action string) ([]byte, bool) {
	t := f.t
	t.Helper()
	endpoint := "/api/v1/repositories/" + repo + "/artifacts/lifecycle"
	code, raw := f.request("GET", endpoint+"?path="+url.QueryEscape(path), "", nil)
	var state store.ArtifactState
	if code != 0 || json.Unmarshal(raw, &state) != nil {
		t.Fatal("lifecycle state", path, string(raw))
	}
	input := store.ArtifactStateRequest{Path: path, Digest: state.Digest, Action: action, ExpectedRevision: state.Revision, Reason: "Check " + action}
	code, raw = f.request("PUT", endpoint, "lifecycle-"+action+"-"+state.Digest[:12], input)
	return raw, code == 0
}

func scheduleHostedRetention(t *testing.T, f *reclaimProcesses, endpoint string, count int) {
	t.Helper()
	req := store.RetentionScheduleRequest{
		RetentionScheduleSettings: store.RetentionScheduleSettings{IntervalSeconds: 3600, MaxTargets: 100, Enabled: true, Reason: "Keep the newest package versions"},
		ExpectedPolicyRevision:    1, AuthorizeFutureRetirements: true, RunImmediately: true, DryRun: true,
	}
	if code, b := f.request("PUT", endpoint, "", req); code != 0 {
		t.Fatal("schedule preview", string(b))
	}
	req.DryRun = false
	if code, b := f.request("PUT", endpoint, "hosted-approve-schedule", req); code != 0 {
		t.Fatal("schedule", string(b))
	}
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(150 * time.Millisecond) {
		code, b := f.request("GET", endpoint, "", nil)
		var state store.RetentionSchedule
		if code != 0 || json.Unmarshal(b, &state) != nil || state.LastError != "" {
			t.Fatal("read schedule", string(b))
		}
		if state.LastJob != "" {
			f.wait(state.LastJob)
			code, raw := f.request("GET", "/api/v1/maintenance/retention-runs/"+state.LastJob, "", nil)
			var detail map[string]any
			if code != 0 || json.Unmarshal(raw, &detail) != nil || detail["retired"] != float64(count) || detail["all_targets_processed"] != true {
				t.Fatal("scheduled retirement", string(raw))
			}
			return
		}
	}
	t.Fatal("worker did not admit scheduled retirement")
}

func collectHostedVersion(t *testing.T, f *reclaimProcesses, tenant, repo string, files map[string][]byte, old []string) {
	t.Helper()
	ctx := t.Context()
	owner, err := pgx.Connect(ctx, f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	// Advance the disposable fixture beyond both age gates. Keep live files
	// just as old so the test must distinguish references from object age.
	if tag, err := owner.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant=$1 AND repository=$2 AND deleted`, tenant, repo); err != nil || tag.RowsAffected() != int64(len(old)) {
		t.Fatal("age retired records", tag, err)
	}
	stale := time.Now().Add(-48 * time.Hour)
	paths := map[string]string{}
	for target, data := range files {
		digest := crypt.Digest(data)
		p := filepath.Join(f.objects, tenant, "sha256", digest[:2], digest)
		if err := os.Chtimes(p, stale, stale); err != nil {
			t.Fatal(err)
		}
		paths[target] = p
	}
	purges := "/api/v1/repositories/" + repo + "/purges"
	req := store.PurgeRequest{MaxTargets: len(old), RetiredSeconds: 3600, DryRun: true, Reason: "Purge only the retired archives"}
	code, b := f.request("POST", purges, "", req)
	var plan store.PurgePlan
	if code != 0 || json.Unmarshal(b, &plan) != nil || len(plan.Items) != len(old) || plan.More {
		t.Fatal("purge preview", string(b))
	}
	expected := map[string]bool{}
	for _, item := range plan.Items {
		if !slices.Contains(old, item.Path) || item.Digest != crypt.Digest(files[item.Path]) || expected[item.Digest] {
			t.Fatal("unexpected purge", item.Path)
		}
		expected[item.Digest] = true
	}
	req.DryRun, req.PreviewDigest = false, plan.Digest
	code, b = f.request("POST", purges, "purge-old-archives", req)
	var applied store.PurgePlan
	if code != 0 || json.Unmarshal(b, &applied) != nil || applied.Purged != len(old) {
		t.Fatal("purge", string(b))
	}
	// A purged reference cannot be restored, even before its object leaves disk.
	lifecycle := "/api/v1/repositories/" + repo + "/artifacts/lifecycle"
	for _, p := range old {
		code, raw := f.request("GET", lifecycle+"?path="+url.QueryEscape(p), "", nil)
		var state store.ArtifactState
		if code != 0 || json.Unmarshal(raw, &state) != nil || !state.Deleted || !state.Purged {
			t.Fatal("purged state", p, string(raw))
		}
		restore := store.ArtifactStateRequest{Path: p, Digest: crypt.Digest(files[p]), Action: "restore", ExpectedRevision: state.Revision, Reason: "Check the permanent purge boundary"}
		if code, raw = f.request("PUT", lifecycle, "purged-"+restore.Digest[:12], restore); code == 0 || !bytes.Contains(raw, []byte(`"artifact_purged"`)) {
			t.Fatal("purged archive restore", p, string(raw))
		}
	}
	const endpoint = "/api/v1/maintenance/cas-reclamations"
	input := store.CASReclaimRequest{Inventory: f.inventory("hosted-inventory"), DryRun: true, Reason: "Collect the retired objects"}
	code, b = f.request("POST", endpoint, "", input)
	var preview casPreview
	if code != 0 || json.Unmarshal(b, &preview) != nil || len(preview.Entries) != len(old) {
		t.Fatal("collection preview", string(b))
	}
	for _, item := range preview.Entries {
		if !expected[item.Digest] {
			t.Fatal("unexpected collection", item.Digest)
		}
		delete(expected, item.Digest)
	}
	input.DryRun, input.PreviewDigest = false, preview.Digest
	code, b = f.request("POST", endpoint, "collect-hosted-objects", input)
	if code != 0 {
		t.Fatal("collection", string(b))
	}
	f.wait(f.job(b))
	for _, p := range old {
		if _, err := os.Stat(paths[p]); !os.IsNotExist(err) {
			t.Fatal("retired object still stored", p, err)
		}
		delete(paths, p)
	}
	for target, p := range paths {
		if data, err := os.ReadFile(p); err != nil || !bytes.Equal(data, files[target]) {
			t.Fatal("live object lost", target, err)
		}
	}
}
