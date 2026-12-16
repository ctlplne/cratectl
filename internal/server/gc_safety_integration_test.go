//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Garbage collection keeps bytes a release manifest names even after their
// artifact rows are gone, removes reclaimed objects' bucket copies from the
// object store (stock Versity Gateway, checked with stock curl), and a
// release created in a transaction that was open when its bytes were
// reclaimed cannot commit.
func TestGCSafetyHonoursReleasesAndReclaimsBucketCopies(t *testing.T) {
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, stopGateway := objectStoreGateway(t, access, secret)
	defer stopGateway()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-gc"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-gc", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, d, token, i := schemaServer(t)
	s.Blobs.SetRemote(remote, nil)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "gc-repo", "format": "generic"}, "create-gc-repo"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	released := []byte("bytes named by a release manifest")
	if w := repairBytes(t, s, token, "PUT", "/r/gc-repo/app/1.0/app.tar", "", released); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, s, token, "POST", "/api/v1/releases", `{"name": "app", "version": "1.0", "artifacts": [{"repository": "gc-repo", "path": "app/1.0/app.tar"}]}`, "Idempotency-Key", "gc-release"); w.Code != 201 {
		t.Fatal("release", w.Code, w.Body.String())
	}
	// The artifact row is forgotten (as a purge would); only the release
	// manifest still names the bytes.
	if _, err := owner.Exec(ctx, `DELETE FROM cratectl.artifacts WHERE tenant=$1 AND repository='gc-repo' AND path='app/1.0/app.tar'`, i.Tenant); err != nil {
		t.Fatal(err)
	}
	orphan, err := s.Blobs.Put(ctx, i.Tenant, strings.NewReader("bytes no reference names"), "", -1)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, digest := range []string{crypt.Digest(released), orphan.Digest} {
		f, err := s.Blobs.Open(i.Tenant, digest)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		os.Chtimes(f.Name(), old, old)
		if code, _ := s3curl(t, access, secret, "--head", endpoint+"/cratectl-gc/"+remote.Key(i.Tenant, digest)); code != "200" {
			t.Fatal("the bucket lacks an object", digest, code)
		}
	}
	w := api("POST", "/api/v1/maintenance/storage-inventories", map[string]int{"page_size": 100}, "gc-inventory")
	var admitted struct {
		Job string `json:"job"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &admitted) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	stop := repairWorker(t, s, d)
	waitRepair(t, s, i, admitted.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	preview := map[string]any{"inventory": admitted.Job, "reason": "reclaim abandoned bytes", "dry_run": true}
	w = api("POST", "/api/v1/maintenance/cas-reclamations", preview, "")
	var plan casPreview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &plan) != nil {
		t.Fatal("preview", w.Code, w.Body.String())
	}
	digests := []string{}
	for _, e := range plan.Entries {
		digests = append(digests, e.Digest)
	}
	if !slices.Equal(digests, []string{orphan.Digest}) || plan.Excluded["referenced"] != 1 {
		t.Fatal("preview did not keep the released bytes", w.Body.String())
	}
	// A release created in a transaction that was open when the orphan was
	// reclaimed cannot name it.
	early, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer early.Rollback(ctx)
	if _, err = early.Exec(ctx, `SELECT set_config('cratectl.tenant',$1,true)`, i.Tenant); err != nil {
		t.Fatal(err)
	}
	preview["dry_run"], preview["preview_digest"] = false, plan.Digest
	if w = api("POST", "/api/v1/maintenance/cas-reclamations", preview, "gc-apply"); w.Code != 202 {
		t.Fatal("apply", w.Code, w.Body.String())
	}
	var applied struct {
		Job string `json:"job"`
	}
	json.Unmarshal(w.Body.Bytes(), &applied)
	stop = repairWorker(t, s, d)
	waitRepair(t, s, i, applied.Job, func(j store.Job) bool { return j.State == "succeeded" })
	stop()
	if code, _ := s3curl(t, access, secret, "--head", endpoint+"/cratectl-gc/"+remote.Key(i.Tenant, orphan.Digest)); code != "404" {
		t.Fatal("the reclaimed object's bucket copy remains", code)
	}
	if code, _ := s3curl(t, access, secret, "--head", endpoint+"/cratectl-gc/"+remote.Key(i.Tenant, crypt.Digest(released))); code != "200" {
		t.Fatal("the released bytes' bucket copy was removed", code)
	}
	if f, err := s.Blobs.Open(i.Tenant, crypt.Digest(released)); err != nil {
		t.Fatal("the released bytes were reclaimed locally", err)
	} else {
		f.Close()
	}
	manifest := `[{"repository":"gc-repo","path":"orphan","digest":"` + orphan.Digest + `","size":24}]`
	_, err = early.Exec(ctx, `INSERT INTO cratectl.releases(tenant,name,version,manifest,manifest_digest,creator) VALUES($1,'late','1.0',$2,$3,'operator')`, i.Tenant, manifest, crypt.Digest([]byte(manifest)))
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "40001" {
		t.Fatal("a release older than the reclamation named the removed bytes", err)
	}
}
