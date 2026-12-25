// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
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
// than a cutoff to the object-store-only tier. Naming an archived
// repository moves the local copies only its archived content needs,
// whatever their age (ADR 0187).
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
		OlderThanDays int    `json:"older_than_days"`
		Limit         int    `json:"limit"`
		DryRun        bool   `json:"dry_run"`
		Repository    string `json:"repository,omitempty"`
	}
	valid := err == nil && decodeManagement(raw, &body)
	// An archived repository's bytes are cold whatever their age.
	minimumAge := 1
	if body.Repository != "" {
		minimumAge = 0
	}
	if !valid || body.OlderThanDays < minimumAge || body.OlderThanDays > 36500 || body.Limit < 1 || body.Limit > 10000 ||
		body.Repository != "" && !store.Name.MatchString(body.Repository) {
		fail(w, 400, "invalid_tiering", "Send older_than_days (1-36500, or from 0 with an archived repository), limit (1-10000), dry_run and optionally repository.")
		return true
	}
	key := r.Header.Get("Idempotency-Key")
	if !body.DryRun && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "idempotency_key_required", "Apply tiering with an 8-128 character Idempotency-Key.")
		return true
	}
	// A repeated request moves nothing: other files may have aged since.
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), raw...))
	if !body.DryRun && s.replayed(w, r, i, key, fp) {
		return true
	}
	cutoff := time.Now().AddDate(0, 0, -body.OlderThanDays)
	var candidates []blob.TierCandidate
	if body.Repository == "" {
		candidates, err = s.Blobs.LocalTierCandidates(i.Tenant, cutoff, body.Limit)
	} else {
		candidates, err = s.archivedTierCandidates(r.Context(), i, body.Repository, cutoff, body.Limit)
	}
	if errors.Is(err, store.ErrRepositoryNotArchived) {
		fail(w, 409, "repository_not_archived", "Archive the repository before moving its bytes out of the local tier, or tier by age without naming it.")
		return true
	}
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
		preview := map[string]any{"candidates": candidates, "count": len(candidates), "bytes": bytes}
		if body.Repository != "" {
			preview["repository"] = body.Repository
		}
		writeJSON(w, 200, preview)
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
	if body.Repository != "" {
		summary["repository"] = body.Repository
	}
	res, err := s.DB.RecordTiering(r.Context(), i, key, fp, summary)
	if err != nil {
		respondErr(w, err)
		return true
	}
	writeLifecycleResult(w, res)
	return true
}

// archivedTierCandidates lists up to limit local copies that only an
// archived repository's content needs, stored before cutoff. It pages
// through the repository's cold objects, skipping those already out of the
// local tier, and reads at most 100,000 of them per request.
func (s *Server) archivedTierCandidates(ctx context.Context, i store.Identity, repo string, cutoff time.Time, limit int) ([]blob.TierCandidate, error) {
	if !s.Blobs.HasRemote() {
		return nil, blob.ErrNoObjectStore
	}
	out := []blob.TierCandidate{}
	after := ""
	for read := 0; read < 100000 && len(out) < limit; {
		page, err := s.DB.ArchivedRepositoryDigests(ctx, i, repo, after, 1000)
		if err != nil {
			return nil, err
		}
		for _, d := range page {
			if c, ok := s.Blobs.LocalCopy(i.Tenant, d.Digest); ok && c.Stored.Before(cutoff) && len(out) < limit {
				out = append(out, c)
			}
		}
		if read += len(page); len(page) < 1000 {
			break
		}
		after = page[len(page)-1].Digest
	}
	return out, nil
}

// tierScheduleManagement reads (GET) or replaces (PUT) the tenant's
// scheduled tiering (ADR 0191); administrators only. Workers that have the
// object store run it.
func (s *Server) tierScheduleManagement(w http.ResponseWriter, r *http.Request, i store.Identity) {
	switch r.Method {
	case http.MethodGet:
		schedule, e := s.DB.TierScheduleOf(r.Context(), i)
		if e != nil {
			respondErr(w, e)
			return
		}
		writeJSON(w, 200, schedule)
	case http.MethodPut:
		if i.Role != "admin" {
			respondErr(w, store.ErrDenied)
			return
		}
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			fail(w, 413, "request_limit", "Limit schedule JSON to 4 KiB.")
			return
		}
		var input store.TierScheduleRequest
		if !decodeManagement(data, &input) || input.Validate() != nil {
			fail(w, 400, "invalid_tier_schedule", "Send older_than_days (1-36500), limit (1-10000), interval_seconds (3600-2592000), enabled and expected_revision.")
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
			fail(w, 400, "idempotency_key_required", "Supply an 8–128 character Idempotency-Key; reuse it only for the identical request.")
			return
		}
		fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
		if s.replayed(w, r, i, key, fp) {
			return
		}
		result, e := s.DB.SetTierSchedule(r.Context(), i, key, fp, input)
		switch {
		case errors.Is(e, store.ErrTierScheduleChanged):
			fail(w, 409, "tier_schedule_changed", "The schedule changed since you read it. Read it again and send its current revision as expected_revision.")
		case e != nil:
			respondErr(w, e)
		default:
			writeLifecycleResult(w, result)
		}
	default:
		w.Header().Set("Allow", "GET, PUT")
		fail(w, 405, "method_not_allowed", "Read the schedule with GET; replace it with PUT.")
	}
}
