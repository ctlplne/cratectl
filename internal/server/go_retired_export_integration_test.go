//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"ctlplne.dev/cratectl/internal/configfile"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestGoRetiredExportRechecksLifecycleAndAllDecisions(t *testing.T) {
	s, token, admin, req, _ := exportServerFixture(t)
	ctx := t.Context()
	api := lifecycleHTTP(t, s, token)
	const exports = "/api/v1/go/exports"
	c := gomodule.Coordinate{Module: req.Module, Version: req.Version}
	base := c.Prefix()
	digests := map[string]string{}
	for _, a := range goInventory(t, s, admin, req.Repository) {
		digests[a.Path] = a.Digest
	}
	change := func(kind, action, key string) {
		t.Helper()
		path := base + "." + kind
		state, err := s.DB.ArtifactState(ctx, admin, req.Repository, path)
		if err != nil {
			t.Fatal(err)
		}
		r := store.ArtifactStateRequest{Path: path, Digest: digests[path], Action: action, Reason: "exercise retired export", ExpectedRevision: state.Revision}
		if w := api("PUT", "/api/v1/repositories/"+req.Repository+"/artifacts/lifecycle", r, key); w.Code != 200 {
			t.Fatal(action, w.Code, w.Body.String())
		}
	}
	retired := map[string]any{"repository": req.Repository, "module": req.Module, "version": req.Version, "lifetime_seconds": req.LifetimeSeconds, "expected_source_revision": req.ExpectedSourceRevision, "retired": true}
	w := api("POST", exports, req, "live-export")
	var live store.GoExportSession
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &live) != nil {
		t.Fatal("live", w.Code)
	}
	if w := api("POST", exports+"/preview", retired, ""); w.Code == 200 {
		t.Fatal("a live version was labeled retired")
	}
	change("zip", "delete", "retire-export-zip")
	if w := api("POST", exports+"/preview", req, ""); w.Code != 404 {
		t.Fatal("ordinary preview", w.Code)
	}
	if w := api("GET", exports+"/"+live.ID+"/mod?generation=1", nil, ""); w.Code != 404 {
		t.Fatal("live session after retirement", w.Code)
	}
	w = api("POST", exports+"/preview", retired, "")
	if w.Code != 200 {
		t.Fatal("retired preview", w.Code, w.Body.String())
	}
	w = api("POST", exports, retired, "retired-export")
	var session store.GoExportSession
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &session) != nil || !session.Retired {
		t.Fatal("retired export", w.Code, w.Body.String())
	}
	if replay := api("POST", exports, retired, "retired-export"); replay.Code != 201 || !bytes.Equal(w.Body.Bytes(), replay.Body.Bytes()) || replay.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatal("unstable replay")
	}
	if w := api("POST", exports, req, "retired-export"); w.Code != 409 {
		t.Fatal("live and retired key collision", w.Code)
	}
	var page struct{ Items []store.GoExportSession }
	if list := api("GET", exports, nil, ""); list.Code != 200 || json.Unmarshal(list.Body.Bytes(), &page) != nil || len(page.Items) != 2 || page.Items[0].Retired || !page.Items[1].Retired {
		t.Fatal("retired session listing", list.Code)
	}
	path := exports + "/" + session.ID
	read := func(kind string, want int) []byte {
		t.Helper()
		w := api("GET", path+"/"+kind+"?generation=1", nil, "")
		if w.Code != want {
			t.Fatal("historical", kind, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	m, err := store.ParseGoExportManifest(read("manifest", 200))
	if err != nil || m.Profile != "cratectl.go.hosted.retired.export.v1" || !m.Artifacts[0].Lifecycle.Deleted || m.Artifacts[1].Lifecycle.Deleted {
		t.Fatal("retired manifest", err)
	}
	for _, kind := range []string{"zip", "info", "mod"} {
		read(kind, 200)
	}
	decide := func(decision string) {
		t.Helper()
		if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
			_, err := store.Decide(ctx, tx, admin, req.Repository, base+".info", digests[base+".info"], decision)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	decide("denied")
	read("zip", 403)
	if w := api("POST", exports+"/preview", retired, ""); w.Code != 403 {
		t.Fatal("denied sibling", w.Code)
	}
	renew := store.GoExportChange{Action: "renew", ExpectedGeneration: 1, LifetimeSeconds: 120, ManifestSHA256: session.Manifest.Digest}
	if w := api("PATCH", path, renew, "renew-denied"); w.Code != 403 {
		t.Fatal("renew denied bundle", w.Code)
	}
	decide("allowed")
	read("zip", 200)
	change("zip", "restore", "restore-export-zip")
	read("manifest", 409)
	change("zip", "delete", "retire-export-zip-again")
	read("zip", 409)
	if w := api("PATCH", path, renew, "renew-stale"); w.Code != 409 {
		t.Fatal("renew after re-retirement", w.Code)
	}
}

// Collect from the real TLS endpoint, stop it, verify the signed collection
// and consume the original ZIP through the file proxy with a new module cache.
func TestGoRetiredExportCollectionWithStockGo(t *testing.T) {
	p, done := newReplicationPairWith(t, "retired-export-unused", true)
	stop := sync.OnceFunc(done)
	t.Cleanup(stop)
	d := newDistributionSite(t, p)
	if err := os.Chmod(d.private, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(d.path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
		return d.path(name)
	}
	const repo = "archive-go"
	c := gomodule.Coordinate{Module: "go.cratectl.invalid/Owned/archive", Version: "v1.0.0"}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "go", Mode: "hosted", Access: "tenant"})
	archive := goPublicationFixtureMod(t, c, "archived asset", []byte("module "+c.Module+"\n\ngo 1.21\n"))
	if w := goHTTP(t, p.s, p.sourceOwner, "PUT", "/go/"+repo+"/"+c.Prefix()+".zip", archive); w.Code != 201 {
		t.Fatal("publish", w.Code)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	change := store.ArtifactStateRequest{Path: c.Prefix() + ".zip", Digest: crypt.Digest(archive), Action: "delete", Reason: "preserve retired release"}
	if w := api("PUT", "/api/v1/repositories/"+repo+"/artifacts/lifecycle", change, "archive-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code)
	}
	config, err := json.Marshal(configfile.Client{Version: 1, URL: p.base, TokenFile: write("source.token", []byte(p.sourceOwner)), CAFile: p.caFile})
	if err != nil {
		t.Fatal(err)
	}
	client := write("source.json", config)
	request, err := json.Marshal(store.GoExportRequest{Repository: repo, Module: c.Module, Version: c.Version, LifetimeSeconds: 300, Retired: true})
	if err != nil {
		t.Fatal(err)
	}
	raw := d.run(true, d.cli, "--config", client, "--method", "POST", "--path", "/api/v1/go/exports", "--body-file", write("request.json", request), "--idempotency-key", "retired-go-export")
	var session store.GoExportSession
	if json.Unmarshal([]byte(raw), &session) != nil || session.ID == "" {
		t.Fatal("created retired session")
	}
	page, err := p.s.DB.JournalEvents(t.Context(), p.source, 0, crypt.MaxJournalPageEvents)
	if err != nil || page.More || page.Through < session.CreatedSequence {
		t.Fatal("complete journal", err)
	}
	statement, err := crypt.JournalCheckpointBytes(crypt.JournalAnchor{Tenant: p.source.Tenant, Sequence: page.Through, Hash: page.ThroughHash})
	if err != nil {
		t.Fatal(err)
	}
	journal, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := write("checkpoint.json", statement)
	signature := d.run(true, d.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", d.path("signer.pem"), "-in", checkpoint)
	common := []string{"--repository", repo, "--module", c.Module, "--version", c.Version, "--export-id", session.ID,
		"--journal-file", write("source.jsonl", append(journal, '\n')), "--journal-tenant", p.source.Tenant,
		"--journal-event-sequence", strconv.FormatInt(session.CreatedSequence, 10), "--journal-through", strconv.FormatInt(page.Through, 10), "--journal-through-hash", page.ThroughHash,
		"--checkpoint-file", checkpoint, "--checkpoint-key-file", d.path("signer.pub"), "--checkpoint-signature-file", write("checkpoint.sig", []byte(signature))}
	collect := append([]string{"go-export-collect", "--config", client, "--generation", "1", "--output-directory", d.path("collected")}, common...)
	d.run(false, d.cli, collect...)
	if _, err := os.Stat(d.path("collected")); !os.IsNotExist(err) {
		t.Fatal("collection without opt-in", err)
	}
	collect = append(collect, "--retired")
	d.run(true, d.cli, collect...)
	d.run(true, d.cli, append(collect, "--resume")...)
	if w := goHTTP(t, p.s, p.sourceOwner, "GET", "/go/"+repo+"/"+c.Prefix()+".mod", nil); w.Code == 200 {
		t.Fatal("retired export exposed a sibling")
	}
	files := []string{"--manifest-file", d.path("collected/manifest.json")}
	for _, kind := range []string{"zip", "mod", "info"} {
		files = append(files, "--"+kind+"-file", d.path("collected/original."+kind))
	}
	args := append(files, common...)
	importArgs := append([]string{"go-export-import", "--config", client, "--destination-repository", repo, "--output-directory", d.path("unexpected"), "--idempotency-key", "no-retired-import"}, args...)
	if out := d.run(false, d.cli, importArgs...); !strings.Contains(out, "historical offline use only") {
		t.Fatal("expected retired import refusal")
	}
	if _, err := os.Stat(d.path("unexpected")); !os.IsNotExist(err) {
		t.Fatal("retired import staged output", err)
	}
	stop()
	offline := append([]string{"go-module-offline", "--retired", "--output-directory", d.path("offline")}, args...)
	var receipt struct {
		Proxy    string `json:"goproxy"`
		Snapshot struct {
			Retired bool `json:"retired"`
		} `json:"export_snapshot"`
	}
	if json.Unmarshal([]byte(d.run(true, d.cli, offline...)), &receipt) != nil || !receipt.Snapshot.Retired || !strings.HasPrefix(receipt.Proxy, "file:") {
		t.Fatal("missing retired receipt")
	}
	goCLI, err := filepath.Abs("../../.cache/go/bin/go")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), goCLI, "mod", "download", "-json", c.Module+"@"+c.Version)
	cmd.Dir = d.private
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GOPATH=" + d.path("gopath"), "GOCACHE=" + d.path("build"), "GOAUTH=off", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOTELEMETRY=off", "GOPROXY=" + receipt.Proxy, "GOSUMDB=off", "GOVCS=*:off", "GOFLAGS=-modcacherw", "GOMODCACHE=" + d.path("download")}
	var got struct{ Zip string }
	out, err := cmd.CombinedOutput()
	if err != nil || json.Unmarshal(out, &got) != nil {
		t.Fatal("offline stock go", err, string(out))
	}
	if data, err := os.ReadFile(got.Zip); err != nil || !bytes.Equal(data, archive) {
		t.Fatal("historical ZIP changed", err)
	}
}
