// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// casReclaimManagement previews or admits removal of unreferenced CAS objects
// observed by a completed storage inventory (ADR 0077).
func (s *Server) casReclaimManagement(w http.ResponseWriter, r *http.Request, i store.Identity) {
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(w, 405, "method_not_allowed", "POST a CAS reclamation preview or apply request; inspect the queued job through the jobs API.")
		return
	}
	if r.URL.RawQuery != "" {
		respondErr(w, store.ErrCASReclaimInput)
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if e != nil {
		fail(w, 413, "request_limit", "Limit the CAS reclamation request to 16 KiB.")
		return
	}
	var input store.CASReclaimRequest
	var fields map[string]json.RawMessage
	if uniqueOCIJSON(data) != nil || !decodeManagement(data, &input) || json.Unmarshal(data, &fields) != nil || fields["dry_run"] == nil || input.Validate() != nil {
		respondErr(w, store.ErrCASReclaimInput)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !input.DryRun && !repairKey(key) {
		fail(w, 400, "idempotency_key_required", "Use an 8–128 character Idempotency-Key for the identical CAS reclamation request.")
		return
	}
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
	if !input.DryRun {
		// A replay returns the original admission even after storage changes.
		if result, found, e := s.DB.ReplayMutation(r.Context(), i, key, fp); e != nil {
			respondErr(w, e)
			return
		} else if found {
			writeLifecycleResult(w, result)
			return
		}
	}
	root, e := s.Blobs.InventoryRoot(i.Tenant)
	if e != nil {
		respondErr(w, e)
		return
	}
	checkpoints, e := s.Blobs.JournalCheckpoints(i.Tenant, root)
	if e != nil {
		respondErr(w, e)
		return
	}
	result, e := s.DB.StartCASReclaim(r.Context(), i, key, fp, root, checkpoints, input)
	if e != nil {
		respondErr(w, e)
		return
	}
	writeLifecycleResult(w, result)
}
