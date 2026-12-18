//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/pkg/cratectl"
)

// The MPL-2.0 Go client SDK (pkg/cratectl) against a real registry and
// PostgreSQL: an administrator creates repositories, a writer uploads a file
// with properties and finds it by property and by path, downloads the exact
// bytes, releases it, and another writer approves the release, which the
// first promotes. The stage reports it verified, and its evidence exports.
// Refusals come back as typed errors.
func TestClientSDKAgainstARealRegistry(t *testing.T) {
	p, done := newReplicationPair(t, "sdk-other")
	defer done()
	ctx := context.Background()
	provision := func(actor, role string) string {
		token, err := crypt.Token()
		if err == nil {
			err = store.Provision(ctx, p.ownerDSN, p.source.Tenant, actor, role, token, time.Now().Add(time.Hour))
		}
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	client := func(token string) *cratectl.Client {
		c, err := cratectl.New(p.base, token)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	admin, builder, qa, reader := client(p.sourceOwner), client(provision("sdk-builder", "writer")), client(provision("sdk-qa", "writer")), client(provision("sdk-reader", "reader"))
	for _, name := range []string{"sdk-files", "sdk-prod"} {
		if err := admin.CreateRepository(ctx, cratectl.Repository{Name: name, Format: "generic", Mode: "hosted", Access: "tenant"}, "sdk-create-"+name); err != nil {
			t.Fatal("create", name, err)
		}
	}
	var api *cratectl.APIError
	if err := reader.CreateRepository(ctx, cratectl.Repository{Name: "sdk-denied", Format: "generic"}, "sdk-create-denied"); !errors.As(err, &api) || api.Status != 403 {
		t.Fatal("a reader created a repository", err)
	}
	if _, err := reader.Repository(ctx, "sdk-absent"); !cratectl.IsNotFound(err) {
		t.Fatal("an absent repository", err)
	}
	if r, err := reader.Repository(ctx, "sdk-files"); err != nil || r.Format != "generic" || r.Mode != "hosted" {
		t.Fatal("repository", r, err)
	}
	body := []byte("bytes uploaded through the client SDK\n")
	stored, err := builder.Upload(ctx, "sdk-files", "app/1.0/app tool.tar", bytes.NewReader(body), int64(len(body)), crypt.Digest(body), map[string]string{"build.number": "12", "team": "sdk"})
	if err != nil || stored.Digest != crypt.Digest(body) || stored.Size != int64(len(body)) {
		t.Fatal("upload", stored, err)
	}
	if properties, err := reader.Properties(ctx, "sdk-files", "app/1.0/app tool.tar"); err != nil || properties["build.number"] != "12" || properties["team"] != "sdk" {
		t.Fatal("properties", properties, err)
	}
	for _, q := range []cratectl.SearchQuery{{Property: "build.number=12"}, {Text: "app tool"}} {
		page, err := reader.Search(ctx, q)
		if err != nil || len(page.Items) != 1 || page.Items[0].Path != "app/1.0/app tool.tar" || page.Items[0].Digest != crypt.Digest(body) {
			t.Fatal("search", q, page, err)
		}
	}
	downloaded, err := reader.Download(ctx, "sdk-files", "app/1.0/app tool.tar")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(downloaded)
	downloaded.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("download", err)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/api/v1/release-stages/prod", `{"position": 1, "required_approvals": 1, "targets": {"sdk-files": "sdk-prod"}}`, "Idempotency-Key", "sdk-stage"); w.Code != 200 {
		t.Fatal("stage", w.Code, w.Body.String())
	}
	release, err := builder.CreateRelease(ctx, "app", "1.0", []cratectl.ReleaseArtifact{{Repository: "sdk-files", Path: "app/1.0/app tool.tar"}}, "sdk-release-app-1.0")
	if err != nil || release.ManifestDigest == "" || len(release.Manifest) != 1 || release.Manifest[0].Digest != crypt.Digest(body) {
		t.Fatal("release", release, err)
	}
	if _, err := builder.DecideRelease(ctx, "app", "1.0", "prod", "approve", "self approval", "sdk-self-approve"); !errors.As(err, &api) || api.Status != 403 {
		t.Fatal("the creator approved its own release", err)
	}
	if _, err := qa.DecideRelease(ctx, "app", "1.0", "prod", "approve", "reviewed", "sdk-approve"); err != nil {
		t.Fatal("approve", err)
	}
	promoted, err := builder.PromoteRelease(ctx, "app", "1.0", "prod", "sdk-promote")
	if err != nil || len(promoted.Promotions) != 1 || promoted.Promotions[0].State != "promoted" {
		t.Fatal("promote", promoted, err)
	}
	if status, err := reader.CurrentRelease(ctx, "app", "prod"); err != nil || status.State != "verified" || status.Version != "1.0" {
		t.Fatal("current release", status, err)
	}
	evidence, err := reader.ReleaseEvidence(ctx, "app", "1.0")
	var bundle struct {
		Format string `json:"format"`
	}
	if err != nil || json.Unmarshal(evidence, &bundle) != nil || !strings.HasPrefix(bundle.Format, "cratectl-release-evidence") {
		t.Fatal("evidence", err, string(evidence))
	}
}
