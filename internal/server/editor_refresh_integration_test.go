//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
	"github.com/jackc/pgx/v5"
)

// A manifest and the VSIX resolve the same archive. Synchronize the
// readers before the first uncached request and repeat with warm bytes.
func TestEditorConcurrentNoCacheReads(t *testing.T) {
	p, raw, root := controlledVSIXMirror(t, false)
	var revalidations atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, vsix.ArchiveAsset) && r.Header.Get("If-None-Match") != "" {
			revalidations.Add(1)
		}
		return false
	}
	p.intercept.Store(&watch)
	_, manifest, err := vsix.Inspect(t.Context(), bytes.NewReader(raw), int64(len(raw)), vsix.Coordinate{ID: "cratectl.helpers", Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		start := make(chan struct{})
		type response struct {
			r    *httptest.ResponseRecorder
			want []byte
		}
		done := make(chan response, 6)
		for n := range 6 {
			asset := []string{vsix.ManifestAsset, vsix.ArchiveAsset + "?redirect=true&install=true"}[n%2]
			go func() {
				<-start
				done <- response{galleryRequest(p.rs, p.replicaReader, "GET", root+asset, nil), [][]byte{manifest, raw}[n%2]}
			}()
		}
		close(start)
		for range 6 {
			read := <-done
			r := read.r
			if r.Code != 200 || !bytes.Equal(read.want, r.Body.Bytes()) {
				t.Error("round", round, "reader", r.Code)
			}
		}
	}
	if revalidations.Load() == 0 {
		t.Fatal("no conditional reads")
	}
}

// Start another discovery after the file has been selected but before
// the first reader can publish its transfer. The source always demands
// revalidation, even for a byte-identical query result.
func TestEditorCatalogRefreshDuringTransfer(t *testing.T) {
	for _, action := range []string{"identical", "failed", "invalidated"} {
		t.Run(action, func(t *testing.T) {
			p, raw, root := controlledVSIXMirror(t, false)
			var transfer, offline atomic.Bool
			watch := func(w http.ResponseWriter, r *http.Request) bool {
				if offline.Load() {
					w.WriteHeader(503)
					return true
				}
				if !strings.HasSuffix(r.URL.Path, vsix.ArchiveAsset) || !transfer.CompareAndSwap(false, true) {
					return false
				}
				if action == "invalidated" {
					err := p.rs.DB.Tx(r.Context(), p.replica, true, func(tx pgx.Tx) error {
						_, err := store.InvalidateRetrieval(r.Context(), tx, p.replica, "remote", store.VSIXCatalogPath)
						return err
					})
					if err != nil {
						t.Error("invalidate", err)
					}
					return false
				}
				offline.Store(action == "failed")
				second := galleryRequest(p.rs, p.replicaReader, "POST", mirrorQuery, []byte(extensionQuery), "Cache-Control", "no-cache")
				if second.Code != map[bool]int{true: 502, false: 200}[offline.Load()] {
					t.Error("second query", second.Code)
				}
				return false
			}
			p.intercept.Store(&watch)
			first := galleryRequest(p.rs, p.replicaReader, "GET", root+vsix.ArchiveAsset, nil)
			if !transfer.Load() {
				t.Fatal("missed transfer")
			}
			if action == "identical" {
				if first.Code != 200 || !bytes.Equal(first.Body.Bytes(), raw) {
					t.Fatal("unchanged source interrupted transfer", first.Code)
				}
			} else if first.Code != 503 || !bytes.Contains(first.Body.Bytes(), []byte("source_configuration_changed")) {
				t.Fatal("unusable catalog authorized transfer", action, first.Code)
			}
		})
	}
}
