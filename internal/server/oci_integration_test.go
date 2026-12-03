//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

func TestOCIReadGuardRejectsRetargetedTag(t *testing.T) {
	if os.Getenv("CRATECTL_DSN") == "" {
		t.Fatal("CRATECTL_DSN required; integration never silently skips")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, e := store.Open(ctx, os.Getenv("CRATECTL_DSN"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Pool.Close()
	i := store.Identity{Tenant: "test-a", Actor: "operator", Role: "admin"}
	repo := fmt.Sprintf("oci-guard-%d", time.Now().UnixNano())
	if e = db.Tx(ctx, i, true, func(tx pgx.Tx) error {
		return store.CreateRepository(ctx, tx, i, store.Repository{Name: repo, Format: "oci"})
	}); e != nil {
		t.Fatal(e)
	}
	server := New(db, nil, "")
	publish := func(label string) {
		t.Helper()
		data := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":{"label":"` + label + `"}}`)
		parsed, e := parseOCIManifest(data, "application/vnd.oci.image.index.v1+json")
		if e != nil {
			t.Fatal(e)
		}
		a := store.Artifact{Path: "app/manifests/sha256:" + crypt.Digest(data), Digest: crypt.Digest(data), Size: int64(len(data)), MediaType: parsed.MediaType}
		_, e = db.MutateRepository(ctx, i, repo, "", "", "oci.manifest.published", func(tx pgx.Tx) (any, int, error) {
			return map[string]string{"label": label}, 201, store.PublishOCI(ctx, tx, i, repo, "app", "latest", a, parsed.metadata("app"))
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	publish("before")
	a, e := db.OCIManifest(ctx, i, repo, "app", "latest")
	if e != nil {
		t.Fatal(e)
	}
	source, e := db.Repository(ctx, i, repo)
	if e != nil {
		t.Fatal(e)
	}
	resolved := resolvedArtifact{artifact: a, source: source, ociImage: "app", ociRef: "latest"}
	publish("after")
	if _, e = server.guardResolved(ctx, i, resolved); !errors.Is(e, store.ErrConflict) {
		t.Fatalf("tag retarget admitted old selection: %v", e)
	}
	resolved.ociRef = "sha256:" + a.Digest
	if current, e := server.guardResolved(ctx, i, resolved); e != nil || current.Digest != a.Digest {
		t.Fatalf("immutable digest changed with tag: %+v %v", current, e)
	}
}

// A contender must join a live, renewed retrieval lease for longer than the old
// fixed poll budget (40 x 50 ms), while tenant fetch saturation on a different
// path still refuses quickly instead of waiting out a lease period.
func TestProxyContenderJoinsSlowLiveLeaseButSaturationRefusesQuickly(t *testing.T) {
	if os.Getenv("CRATECTL_DSN") == "" {
		t.Fatal("CRATECTL_DSN required; integration never silently skips")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, e := store.Open(ctx, os.Getenv("CRATECTL_DSN"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Pool.Close()
	var slowFetches, otherFetches atomic.Int32
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		if r.URL.Path != "/slow-object" {
			otherFetches.Add(1)
			w.Write([]byte("other bytes"))
			return
		}
		slowFetches.Add(1)
		select {
		case <-release:
		case <-time.After(20 * time.Second):
		}
		w.Write([]byte("slow shared bytes"))
	}))
	defer origin.Close()
	i := store.Identity{Tenant: "test-a", Actor: "operator", Role: "admin"}
	repo := store.Repository{Name: fmt.Sprintf("slow-lease-%d", time.Now().UnixNano()), Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: []string{"127.0.0.1/32"}}, Cache: store.CacheSettings{FreshSeconds: 60}}}
	var live int
	if e = db.Tx(ctx, i, true, func(tx pgx.Tx) error {
		if e := store.CreateRepository(ctx, tx, i, repo); e != nil {
			return e
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.retrievals WHERE state='fetching' AND lease_until>clock_timestamp()`).Scan(&live)
	}); e != nil {
		t.Fatal(e)
	}
	objects, e := blob.New(t.TempDir(), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	server := New(db, objects, "")
	server.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	server.ProxyLease = 10 * time.Second
	// Exactly one more live fetch fits in this tenant.
	if e = server.ConfigureConcurrency(16, 8, live+1); e != nil {
		t.Fatal(e)
	}
	type outcome struct {
		bytes string
		err   error
	}
	read := func(path string) outcome {
		resolved, e := server.resolveProxy(ctx, i, repo, path, false)
		if e != nil {
			return outcome{err: e}
		}
		f, e := objects.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
		if e != nil {
			return outcome{err: e}
		}
		defer f.Close()
		data := make([]byte, resolved.artifact.Size)
		_, e = f.ReadAt(data, 0)
		return outcome{bytes: string(data), err: e}
	}
	results := make(chan outcome, 5)
	go func() { results <- read("slow-object") }()
	for slowFetches.Load() == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("holder never reached the origin")
		case <-time.After(10 * time.Millisecond):
		}
	}
	for n := 0; n < 4; n++ {
		go func() { results <- read("slow-object") }()
	}
	began := time.Now()
	saturated := read("other-object")
	if !errors.Is(saturated.err, store.ErrBusy) || time.Since(began) > 6*time.Second || otherFetches.Load() != 0 {
		t.Fatal("tenant fetch saturation did not refuse promptly", saturated.err, time.Since(began), otherFetches.Load())
	}
	if wait := 3500*time.Millisecond - time.Since(began); wait > 0 {
		time.Sleep(wait)
	}
	close(release)
	for n := 0; n < 5; n++ {
		if got := <-results; got.err != nil || got.bytes != "slow shared bytes" {
			t.Errorf("contender on a live renewed lease failed: %v %q", got.err, got.bytes)
		}
	}
	if slowFetches.Load() != 1 {
		t.Errorf("slow origin fetches: %d", slowFetches.Load())
	}
}

func TestSameProxyMissWaitsForSharedFillAdmission(t *testing.T) {
	if os.Getenv("CRATECTL_DSN") == "" {
		t.Fatal("CRATECTL_DSN required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, e := store.Open(ctx, os.Getenv("CRATECTL_DSN"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Pool.Close()
	var fetches atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		w.Write([]byte("owned coalesced bytes"))
	}))
	defer origin.Close()
	i := store.Identity{Tenant: "test-a", Actor: "operator", Role: "admin"}
	repo := store.Repository{Name: fmt.Sprintf("fill-admission-%d", time.Now().UnixNano()), Format: "generic", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: []string{"127.0.0.1/32"}}, Cache: store.CacheSettings{FreshSeconds: 60}}}
	if e = db.Tx(ctx, i, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, i, repo) }); e != nil {
		t.Fatal(e)
	}
	objects, e := blob.New(t.TempDir(), 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	server := New(db, objects, "")
	server.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	if e = server.ConfigureConcurrency(16, 2, 32); e != nil {
		t.Fatal(e)
	}
	locked, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- db.Tx(ctx, i, true, func(tx pgx.Tx) error {
			close(locked)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	<-locked
	results := make(chan error, 8)
	started := make(chan struct{}, 8)
	for n := 0; n < 8; n++ {
		go func() {
			started <- struct{}{}
			_, e := server.resolveProxy(ctx, i, repo, "same-object", false)
			results <- e
		}()
	}
	for n := 0; n < 8; n++ {
		<-started
	}
	time.Sleep(80 * time.Millisecond)
	close(release)
	if e = <-finished; e != nil {
		t.Fatal(e)
	}
	for n := 0; n < 8; n++ {
		if e = <-results; e != nil {
			t.Errorf("same-key contender was rejected before the owner could acquire its lease: %v", e)
		}
	}
	if fetches.Load() != 1 {
		t.Errorf("same-key origin fetches: %d", fetches.Load())
	}
}

// A 304 validates the root representation only. Its complete dependency graph
// must still be renewed, and mutable manifest reuse requires a strong validator.
func TestOCIManifestRevalidationPreservesExactIdentityAndRefreshesChildren(t *testing.T) {
	if os.Getenv("CRATECTL_DSN") == "" {
		t.Fatal("CRATECTL_DSN required")
	}
	for _, mode := range []string{"strong", "weak", "date", "unsolicited", "changed-304"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			db, e := store.Open(ctx, os.Getenv("CRATECTL_DSN"))
			if e != nil {
				t.Fatal(e)
			}
			defer db.Pool.Close()
			config := []byte("{}")
			body := func(label string) []byte {
				return []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:%s","size":2,"mediaType":"application/vnd.example.config"},"layers":[],"annotations":{"label":"%s"}}`, crypt.Digest(config), label))
			}
			var manifests, children, conditional atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "max-age=60, stale-if-error=120")
				if strings.Contains(r.URL.Path, "/blobs/") {
					children.Add(1)
					w.Write(config)
					return
				}
				n := manifests.Add(1)
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				if mode == "strong" || mode == "changed-304" {
					w.Header().Set("ETag", `"exact-root"`)
				}
				if mode == "weak" {
					w.Header().Set("ETag", `W/"equivalent-root"`)
				}
				if mode == "date" {
					w.Header().Set("Last-Modified", "Wed, 28 Oct 2026 12:00:00 GMT")
				}
				if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
					conditional.Add(1)
					if mode == "changed-304" {
						w.Header().Set("ETag", `"different-root"`)
					}
					w.WriteHeader(304)
					return
				}
				if n > 1 && mode == "unsolicited" {
					w.WriteHeader(304)
					return
				}
				label := "before"
				if n > 1 {
					label = "after"
				}
				w.Write(body(label))
			}))
			defer origin.Close()
			i := store.Identity{Tenant: "test-a", Actor: "operator", Role: "admin"}
			repo := store.Repository{Name: fmt.Sprintf("oci-validators-%d", time.Now().UnixNano()), Format: "oci", Mode: "proxy", Settings: store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/v2/", Networks: []string{"127.0.0.1/32"}}, Cache: store.CacheSettings{FreshSeconds: 60, StaleSeconds: 120}}}
			if e = db.Tx(ctx, i, true, func(tx pgx.Tx) error { return store.CreateRepository(ctx, tx, i, repo) }); e != nil {
				t.Fatal(e)
			}
			repo, e = db.Repository(ctx, i, repo.Name)
			if e != nil {
				t.Fatal(e)
			}
			objects, e := blob.New(t.TempDir(), 1<<20)
			if e != nil {
				t.Fatal(e)
			}
			server := New(db, objects, "")
			server.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
			first, e := server.resolveOCI(ctx, i, repo, "app", "manifests", "latest", false)
			if e != nil {
				t.Fatal(e)
			}
			second, e := server.resolveOCI(ctx, i, repo, "app", "manifests", "latest", true)
			if mode == "unsolicited" || mode == "changed-304" {
				if !errors.Is(e, errUpstreamIntegrity) {
					t.Fatalf("invalid 304 admitted: %v", e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if children.Load() != 2 {
				t.Fatalf("root revalidation skipped dependency renewal: %d", children.Load())
			}
			if mode == "strong" {
				if conditional.Load() != 1 || second.artifact.Digest != first.artifact.Digest || second.cache != "revalidated" {
					t.Fatalf("strong root identity lost: %d %s", conditional.Load(), second.cache)
				}
			} else if conditional.Load() != 0 || second.artifact.Digest == first.artifact.Digest {
				t.Fatalf("weak/time validator reused exact digest: conditionals=%d digest=%s", conditional.Load(), second.artifact.Digest)
			}
		})
	}
}
