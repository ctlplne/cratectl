//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Fill a maximum purge page and overflow by one whole version. Place
// more than a page of protected paths first, in canonical path order.
// Publish every version through the authenticated HTTP adapter. Seed only
// the retirement history to avoid measuring thousands of unrelated jobs.
func TestGoPurgeFullBatchAfterProtectedVersions(t *testing.T) {
	const repo = "go-purge-batch"
	const endpoint = "/api/v1/repositories/" + repo + "/purges"
	const protected = 230
	const eligible = store.MaxPurgeTargets/3 + 1
	const versions = 3*protected + eligible
	s, _, token, admin := schemaServer(t)
	mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	ctx := t.Context()
	api := lifecycleHTTP(t, s, token)
	prefixes := make([]string, versions)
	start := time.Now()
	for i := range prefixes {
		c := gomodule.Coordinate{Module: "go.cratectl.invalid/batch", Version: fmt.Sprintf("v1.0.%d", 1000+i)}
		prefixes[i] = c.Prefix()
		archive, _ := goPublicationFixture(t, c, c.Version)
		if w := goHTTP(t, s, token, "PUT", "/go/"+repo+"/"+prefixes[i]+".zip", archive); w.Code != 201 {
			t.Fatal("publish", i, w.Code, w.Body.String())
		}
	}
	t.Logf("published versions=%d elapsed_ms=%d", versions, time.Since(start).Milliseconds())
	// The first group is missing one retirement per version. A hold on
	// just the .mod protects each triple in the next group. In the third
	// group only the .zip is too recent. The remaining versions are eligible.
	err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.artifact_lifecycle
 (tenant,repository,path,digest,deleted,revision,hold_reason,reason,actor,changed_at,change_sequence)
 SELECT a.tenant,a.repository,a.path,a.digest,true,1,
 CASE WHEN p.n>$4 AND p.n<=2*$4 AND k.ext='.mod' THEN 'retain owned fixture' ELSE '' END,
 'owned batch fixture',$5,
 CASE WHEN p.n>2*$4 AND p.n<=3*$4 AND k.ext='.zip' THEN statement_timestamp()
 ELSE statement_timestamp()-interval '2 hours' END,1
 FROM unnest($3::text[]) WITH ORDINALITY p(prefix,n)
 CROSS JOIN (VALUES ('.info'),('.mod'),('.zip')) k(ext)
 JOIN cratectl.artifacts a ON a.tenant=$1 AND a.repository=$2 AND a.path=p.prefix||k.ext
 WHERE p.n>$4 OR k.ext<>'.info'`, admin.Tenant, repo, prefixes, protected, admin.Actor)
		if err == nil && tag.RowsAffected() != 3*versions-protected {
			return fmt.Errorf("seeded %d lifecycle paths", tag.RowsAffected())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	req := store.PurgeRequest{RetiredSeconds: 3600, MaxTargets: store.MaxPurgeTargets, Reason: "Collect complete batches", DryRun: true}
	wantSkipped := map[string]int{"incomplete": protected * 2, "held": protected * 3, "recent": protected * 3}
	check := func(request store.PurgeRequest, key string, offset, num int, more bool) store.PurgePlan {
		t.Helper()
		started := time.Now()
		w := api("POST", endpoint, request, key)
		elapsed := time.Since(started)
		var plan store.PurgePlan
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
			t.Fatalf("purge HTTP %d: %.260s", w.Code, w.Body.String())
		}
		if len(plan.Items) != num*3 || plan.More != more || !maps.Equal(plan.Skipped, wantSkipped) || plan.Digest == "" {
			t.Fatalf("purge paths=%d more=%t skipped=%v", len(plan.Items), plan.More, plan.Skipped)
		}
		if !request.DryRun && (plan.Purged != num*3 || plan.Digest != request.PreviewDigest) {
			t.Fatal("purge diverged from preview", plan.Purged)
		}
		for n, item := range plan.Items {
			expected := prefixes[protected*3+offset+n/3] + [3]string{".info", ".mod", ".zip"}[n%3]
			if item.Path != expected {
				t.Fatalf("item %d is %q, wanted %q", n, item.Path, expected)
			}
		}
		t.Logf("dry_run=%t limit=%d selected=%d more=%t elapsed_us=%d response_bytes=%d", request.DryRun, request.MaxTargets, len(plan.Items), plan.More, elapsed.Microseconds(), w.Body.Len())
		return plan
	}
	const batch = eligible - 1
	plan := check(req, "", 0, batch, true)
	for range 4 {
		if check(req, "", 0, batch, true).Digest != plan.Digest {
			t.Fatal("unstable preview")
		}
	}
	single := req
	single.MaxTargets = 3
	check(single, "", 0, 1, true)
	apply := req
	apply.DryRun, apply.PreviewDigest = false, plan.Digest
	check(apply, "first-purge-batch", 0, batch, true)
	// Replaying the first request must not consume the next version.
	check(apply, "first-purge-batch", 0, batch, true)
	last := check(req, "", batch, 1, false)
	apply.PreviewDigest = last.Digest
	check(apply, "last-purge-batch", batch, 1, false)
	check(req, "", eligible, 0, false)
}
