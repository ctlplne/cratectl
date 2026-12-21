//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/blob"
	"github.com/jackc/pgx/v5"
)

func TestPurgeBatchRollsBackEveryPathOnStaleSelection(t *testing.T) {
	ctx := t.Context()
	_, db, _, token, _ := schemaFixture(t)
	i, err := db.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	const repo = "batch-files"
	if err := db.Tx(ctx, i, true, func(tx pgx.Tx) error {
		return CreateRepository(ctx, tx, i, Repository{Name: repo, Format: "generic", Mode: "hosted", Access: "tenant"})
	}); err != nil {
		t.Fatal(err)
	}
	objects, err := blob.New(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"one.txt", "two.txt", "three.txt"} {
		obj, err := objects.Put(ctx, i.Tenant, strings.NewReader("retained "+path), "", -1)
		if err != nil {
			t.Fatal(err)
		}
		a := Artifact{Path: path, Digest: obj.Digest, Size: obj.Size, MediaType: "application/octet-stream"}
		if err := db.Publish(ctx, i, repo, []Artifact{a}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ChangeArtifactState(ctx, i, repo, "retire-"+path, a.Digest, lifecycleInput(a, "delete", 0), 20, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Tx(ctx, i, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE repository=$1`, repo)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	req := PurgeRequest{DryRun: true, RetiredSeconds: 3600, MaxTargets: 3, Reason: "Collect three retired paths"}
	preview := func() PurgePlan {
		t.Helper()
		r, err := db.PurgeRetired(ctx, i, repo, "", "", req)
		var plan PurgePlan
		if err != nil || json.Unmarshal(r.Body, &plan) != nil || len(plan.Items) != 3 || plan.More {
			t.Fatal("preview", err, string(r.Body))
		}
		return plan
	}
	original := preview()
	for name, alter := range map[string]func([]PurgeItem){
		"revision":  func(p []PurgeItem) { p[1].Revision++ },
		"digest":    func(p []PurgeItem) { p[1].Digest = p[0].Digest },
		"absent":    func(p []PurgeItem) { p[1].Path = "absent.txt" },
		"duplicate": func(p []PurgeItem) { p[1] = p[0] },
	} {
		plan := original
		plan.Items = slices.Clone(original.Items)
		alter(plan.Items)
		err := db.Tx(ctx, i, true, func(tx pgx.Tx) error { return applyPurgeBatch(ctx, tx, i, &plan, req.Reason) })
		if !errors.Is(err, ErrPurgeChanged) || plan.Purged != 0 {
			t.Fatalf("%s mismatch: %v, purged=%d", name, err, plan.Purged)
		}
		if preview().Digest != original.Digest {
			t.Fatal("partial mutation", name)
		}
	}
	req.DryRun, req.PreviewDigest = false, original.Digest
	if _, err := db.PurgeRetired(ctx, i, repo, "approved-batch", original.Digest, req); err != nil {
		t.Fatal(err)
	}
	for _, item := range original.Items {
		state, err := db.ArtifactState(ctx, i, repo, item.Path)
		if err != nil || !state.Purged || state.Revision != item.Revision+1 {
			t.Fatal(item.Path, state, err)
		}
	}
}
