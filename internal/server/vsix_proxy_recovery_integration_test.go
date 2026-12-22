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

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
	"github.com/jackc/pgx/v5"
)

// Keep both registries live. Intercept only the designated transfer.
func controlledVSIXMirror(t *testing.T, review bool) (*replicationPair, []byte, string) {
	t.Helper()
	p, done := newReplicationPairOn(t, "editor-cache", true, true)
	t.Cleanup(done)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "private", Format: store.VSIXFormat, Access: "restricted"})
	vsixMirror(t, p, "remote", review)
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", true, false)
	raw, _ := localVSIX(t, "helpers", "1.2.3", "controlled")
	if w := galleryRequest(p.s, p.sourceOwner, "PUT", "/vscode/private/"+mirrorPath, raw); w.Code != 201 {
		t.Fatal(w.Code)
	}
	return p, raw, "/vscode/remote/assets/cratectl.helpers/1.2.3/" + crypt.Digest(raw) + "/"
}

const mirrorPath = "extensions/cratectl.helpers/1.2.3.vsix"
const mirrorQuery = "/vscode/remote/" + vsix.QueryPath

func TestVSIXProxyReviewAndReplacement(t *testing.T) {
	p, raw, root := controlledVSIXMirror(t, true)
	var replace atomic.Bool
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, vsix.ArchiveAsset) || !replace.CompareAndSwap(true, false) {
			return false
		}
		// Origin withdraws this version between the start and end of transfer.
		// Complete the original response only after another reader observes it.
		rr := httptest.NewRecorder()
		p.s.ServeHTTP(rr, r)
		if rr.Code != 200 || !bytes.Equal(rr.Body.Bytes(), raw) {
			t.Error("first origin response", rr.Code)
			w.WriteHeader(500)
			return true
		}
		if err := p.s.DB.Tx(r.Context(), p.source, true, func(tx pgx.Tx) error {
			_, err := store.Decide(r.Context(), tx, p.source, "private", mirrorPath, crypt.Digest(raw), "denied")
			return err
		}); err != nil {
			t.Error("withdraw", err)
			w.WriteHeader(500)
			return true
		}
		page := galleryRequest(p.rs, p.replicaReader, "POST", mirrorQuery, []byte(extensionQuery), "Cache-Control", "no-cache")
		if page.Code != 200 || bytes.Contains(page.Body.Bytes(), []byte("helpers")) {
			t.Error("expected empty refreshed gallery", page.Code)
		}
		w.Write(raw)
		return true
	}
	p.intercept.Store(&watch)
	list := func(n int) {
		t.Helper()
		page := galleryRequest(p.rs, p.replicaReader, "POST", mirrorQuery, []byte(extensionQuery))
		if page.Code != 200 {
			t.Fatal("query", page.Code)
		}
		parseGallery(t, page.Body.Bytes(), n)
	}
	list(0)
	replace.Store(true)
	link := root + vsix.ArchiveAsset
	w := galleryRequest(p.rs, p.replicaReader, "GET", link, nil)
	if w.Code != 503 || !bytes.Contains(w.Body.Bytes(), []byte("source_configuration_changed")) {
		t.Fatal("changed catalog", w.Code)
	}
	state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "remote", mirrorPath)
	if err != nil || state.State != "failed" || state.LastError != "upstream_vsix_binding_changed" {
		t.Fatal("wrong transfer outcome", state.State, state.LastError, err)
	}
	galleryDecide(t, p.s, p.source, "private", mirrorPath, raw, "allowed")
	if w := galleryRequest(p.rs, p.replicaReader, "GET", link, nil, "Cache-Control", "no-cache"); w.Code != 403 {
		t.Fatal("review required", w.Code)
	}
	list(0)
	galleryDecide(t, p.rs, p.replica, "remote", mirrorPath, raw, "allowed")
	list(1)
	if w := galleryRequest(p.rs, p.replicaReader, "GET", link, nil); w.Code != 200 || !bytes.Equal(raw, w.Body.Bytes()) {
		t.Fatal("approved bytes", w.Code)
	}
	galleryDecide(t, p.rs, p.replica, "remote", mirrorPath, raw, "denied")
	list(0)
	if w := galleryRequest(p.rs, p.replicaReader, "GET", root+vsix.ManifestAsset, nil); w.Code != 403 {
		t.Fatal("denied manifest", w.Code)
	}
}

func TestVSIXProxyTransferRecovery(t *testing.T) {
	p, raw, root := controlledVSIXMirror(t, false)
	var fault atomic.Value
	fault.Store("missing")
	var catalogs, downloads atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case strings.HasSuffix(r.URL.Path, vsix.QueryPath):
			catalogs.Add(1)
			if fault.Load() == "offline" {
				w.WriteHeader(503)
				return true
			}
			rr := httptest.NewRecorder()
			p.s.ServeHTTP(rr, r)
			data := rr.Body.Bytes()
			switch fault.Load() {
			case "changed":
				data = bytes.ReplaceAll(data, []byte("^1.80.0"), []byte("^1.79.0"))
			case "substitute":
				data = bytes.ReplaceAll(data, []byte(crypt.Digest(raw)), []byte(strings.Repeat("0", 64)))
			}
			w.Header().Set("Cache-Control", "max-age=120")
			w.WriteHeader(rr.Code)
			w.Write(data)
		case strings.HasSuffix(r.URL.Path, vsix.ArchiveAsset):
			downloads.Add(1)
			switch fault.Load() {
			case "missing":
				w.WriteHeader(404)
			case "short":
				w.Header().Set("Content-Length", "1048576")
				w.Write(raw[:len(raw)/2])
			case "corrupt":
				data := bytes.Clone(raw)
				data[len(data)-1] ^= 1
				w.Write(data)
			case "retry":
				w.WriteHeader(503)
			default:
				w.Write(raw)
			}
		default:
			t.Error("unexpected source request")
			w.WriteHeader(404)
		}
		return true
	}
	p.intercept.Store(&watch)
	link := root + vsix.ArchiveAsset
	get := func(code int, force bool) []byte {
		t.Helper()
		var h []string
		if force {
			h = []string{"Cache-Control", "no-cache"}
		}
		w := galleryRequest(p.rs, p.replicaReader, "GET", link, nil, h...)
		if w.Code != code || bytes.Equal(w.Body.Bytes(), raw) != (code == 200) {
			t.Fatal(fault.Load(), "archive", w.Code, "want", code)
		}
		return w.Body.Bytes()
	}
	get(404, false)
	get(404, false)
	if catalogs.Load() != 1 || downloads.Load() != 1 {
		t.Fatal("negative cache", catalogs.Load(), downloads.Load())
	}
	page := galleryRequest(p.rs, p.replicaReader, "POST", mirrorQuery, []byte(extensionQuery))
	parseGallery(t, page.Body.Bytes(), 0)
	for _, failure := range []string{"short", "corrupt", "changed"} {
		fault.Store(failure)
		body := get(502, true)
		if failure == "corrupt" && !bytes.Contains(body, []byte("upstream_integrity_failure")) {
			t.Fatal("wrong integrity outcome")
		}
		state, err := p.rs.DB.Retrieval(t.Context(), p.replica, "remote", mirrorPath)
		if err != nil || state.State != "failed" || state.LastError == "" {
			t.Fatal("failure state", failure, state.State, err)
		}
	}
	fault.Store("repaired")
	get(200, true)
	get(200, false)
	if downloads.Load() != 5 {
		t.Fatal("fresh archive missed", downloads.Load())
	}
	fault.Store("retry")
	get(200, true)
	fault.Store("offline")
	get(502, true)
	get(502, false)
	fault.Store("substitute")
	get(409, true)
	if downloads.Load() != 6 {
		t.Fatal("fetched under failed or changed catalog", downloads.Load())
	}
	fault.Store("repaired")
	get(200, true)
}
