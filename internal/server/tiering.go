// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// tieringManagement serves POST /api/v1/maintenance/tiering (ADR 0136):
// preview, or apply with an idempotency key, moving local copies older
// than a cutoff to the object-store-only tier.
func (s *Server) tieringManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "maintenance/tiering" {
		return false
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "method_not_allowed", "Preview or apply tiering with POST.")
		return true
	}
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	var body struct {
		OlderThanDays int  `json:"older_than_days"`
		Limit         int  `json:"limit"`
		DryRun        bool `json:"dry_run"`
	}
	if err != nil || !decodeManagement(raw, &body) || body.OlderThanDays < 1 || body.OlderThanDays > 36500 || body.Limit < 1 || body.Limit > 10000 {
		fail(w, 400, "invalid_tiering", "Send older_than_days (1-36500), limit (1-10000) and dry_run.")
		return true
	}
	key := r.Header.Get("Idempotency-Key")
	if !body.DryRun && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "idempotency_key_required", "Apply tiering with an 8-128 character Idempotency-Key.")
		return true
	}
	candidates, err := s.Blobs.LocalTierCandidates(i.Tenant, time.Now().AddDate(0, 0, -body.OlderThanDays), body.Limit)
	if errors.Is(err, blob.ErrNoObjectStore) {
		fail(w, 409, "object_store_required", "Configure an object store (--object-store-config) before moving bytes out of the local tier.")
		return true
	}
	if err != nil {
		respondErr(w, err)
		return true
	}
	var bytes int64
	for _, c := range candidates {
		bytes += c.Size
	}
	w.Header().Set("Cache-Control", "no-store")
	if body.DryRun {
		writeJSON(w, 200, map[string]any{"candidates": candidates, "count": len(candidates), "bytes": bytes})
		return true
	}
	evicted, kept := []string{}, 0
	var freed int64
	for _, c := range candidates {
		ok, err := s.Blobs.EvictLocal(r.Context(), i.Tenant, c)
		if err != nil {
			respondErr(w, err)
			return true
		}
		if ok {
			evicted = append(evicted, c.Digest)
			freed += c.Size
		} else {
			kept++
		}
	}
	summary := map[string]any{"older_than_days": body.OlderThanDays, "evicted": len(evicted), "kept": kept, "bytes": freed, "digests": evicted}
	res, err := s.DB.RecordTiering(r.Context(), i, key, crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), raw...)), summary)
	if err != nil {
		respondErr(w, err)
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.Status)
	w.Write(res.Body)
	return true
}
