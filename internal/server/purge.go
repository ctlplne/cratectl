// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"io"
	"net/http"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// purgeManagement serves POST /api/v1/repositories/NAME/purges (ADR 0156):
// a dry run previews the retired content a purge would mark, and an apply
// with the preview's digest and an Idempotency-Key marks it.
func (s *Server) purgeManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	bits := strings.Split(p, "/")
	if len(bits) != 3 || bits[0] != "repositories" || bits[2] != "purges" {
		return false
	}
	if !store.Name.MatchString(bits[1]) {
		fail(w, 400, "invalid_repository", "Choose one repository name.")
		return true
	}
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "method_not_allowed", "Preview or apply a purge with POST.")
		return true
	}
	if r.URL.RawQuery != "" {
		fail(w, 400, "invalid_query", "Send purge parameters in the JSON body.")
		return true
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if e != nil {
		fail(w, 413, "request_limit", "Limit purge JSON to 16 KiB.")
		return true
	}
	var input store.PurgeRequest
	if !decodeManagement(data, &input) {
		fail(w, 400, "invalid_purge_request", "Send retired_seconds of at least 3600, max_targets of 1 to 1000, a bounded reason, and dry_run or a preview_digest.")
		return true
	}
	key := r.Header.Get("Idempotency-Key")
	if !input.DryRun && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "idempotency_key_required", "Supply an 8–128 character Idempotency-Key; reuse it only for the identical request.")
		return true
	}
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
	if !input.DryRun {
		prior, found, e := s.DB.ReplayMutation(r.Context(), i, key, fp)
		if e != nil {
			respondErr(w, e)
			return true
		}
		if found {
			writeLifecycleResult(w, prior)
			return true
		}
	}
	result, e := s.DB.PurgeRetired(r.Context(), i, bits[1], key, fp, input)
	switch {
	case errors.Is(e, store.ErrPurgeInput):
		fail(w, 400, "invalid_purge_request", "Purge applies to hosted repositories other than OCI, with retired_seconds of at least 3600, max_targets of 1 to 1000, a bounded reason, and dry_run or a preview_digest.")
	case errors.Is(e, store.ErrPurgeChanged):
		fail(w, 409, "purge_changed", "The repository's retired content changed since the preview. Preview again and apply the new digest.")
	case e != nil:
		respondErr(w, e)
	default:
		writeLifecycleResult(w, result)
	}
	return true
}
