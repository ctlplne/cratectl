// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// credentialManagement serves tenant credential administration (ADR 0092):
//
//	GET  /api/v1/credentials?after=ID&limit=N
//	POST /api/v1/credentials                 {"actor","role","expires_at","description"}
//	POST /api/v1/credentials/{id}/revoke     {"grace_seconds"}
//	POST /api/v1/credentials/{id}/rotate     {"expires_at","grace_seconds"}
//	POST /api/v1/credentials/sessions/revoke {"source","actor"}
//
// Only admins may call them. New tokens appear once, in the response that
// issues them; replays and listings never include a token.
func (s *Server) credentialManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "credentials")
	if !ok || rest != "" && !strings.HasPrefix(rest, "/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		s.listCredentials(w, r, i)
	case rest == "" && r.Method == http.MethodPost:
		s.credentialMutation(w, r, i, "", "issue")
	case len(parts) == 2 && parts[0] == "sessions" && parts[1] == "revoke" && r.Method == http.MethodPost:
		s.credentialMutation(w, r, i, "", "sessions")
	case len(parts) == 2 && (parts[1] == "revoke" || parts[1] == "rotate") && r.Method == http.MethodPost:
		if !store.ValidCredentialID(parts[0]) {
			respondErr(w, store.ErrNotFound)
			return true
		}
		s.credentialMutation(w, r, i, parts[0], parts[1])
	default:
		fail(w, 405, "method_not_allowed", "List credentials with GET /api/v1/credentials; issue with POST; revoke or rotate with POST /api/v1/credentials/ID/revoke or /rotate; end sign-in sessions with POST /api/v1/credentials/sessions/revoke.")
	}
	return true
}

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request, i store.Identity) {
	q := r.URL.Query()
	limit := 100
	for key, values := range q {
		if key != "after" && key != "limit" || len(values) != 1 {
			respondErr(w, store.ErrCredentialInput)
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil {
			respondErr(w, store.ErrCredentialInput)
			return
		}
		limit = n
	}
	items, next, e := s.DB.Credentials(r.Context(), i, q.Get("after"), limit)
	if e != nil {
		respondErr(w, e)
		return
	}
	if items == nil {
		items = []store.Credential{}
	}
	body := map[string]any{"credentials": items, "next": nil}
	if next != "" {
		body["next"] = next
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) credentialMutation(w http.ResponseWriter, r *http.Request, i store.Identity, id, action string) {
	if r.URL.RawQuery != "" {
		respondErr(w, store.ErrCredentialInput)
		return
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil {
		fail(w, 413, "request_limit", "Limit the credential request to 4 KiB.")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !repairKey(key) {
		fail(w, 400, "idempotency_key_required", "Use an 8–128 character Idempotency-Key and repeat it only with identical request bytes.")
		return
	}
	fp := crypt.Digest(append([]byte(r.Method+"\n"+r.URL.Path+"\n"), data...))
	var result store.Result
	var token string
	switch action {
	case "issue":
		var input store.CredentialRequest
		if !decodeManagement(data, &input) {
			respondErr(w, store.ErrCredentialInput)
			return
		}
		result, token, e = s.DB.IssueCredential(r.Context(), i, key, fp, input)
	case "revoke":
		var input struct {
			Grace int64 `json:"grace_seconds"`
		}
		if len(data) > 0 && !decodeManagement(data, &input) {
			respondErr(w, store.ErrCredentialInput)
			return
		}
		result, e = s.DB.RevokeCredential(r.Context(), i, key, fp, id, time.Duration(input.Grace)*time.Second)
	case "sessions":
		var input store.SessionRevocation
		if len(data) > 0 && !decodeManagement(data, &input) {
			respondErr(w, store.ErrCredentialInput)
			return
		}
		result, e = s.DB.RevokeSessions(r.Context(), i, key, fp, input)
	case "rotate":
		var input struct {
			Expires time.Time `json:"expires_at"`
			Grace   int64     `json:"grace_seconds"`
		}
		if !decodeManagement(data, &input) {
			respondErr(w, store.ErrCredentialInput)
			return
		}
		result, token, e = s.DB.RotateCredential(r.Context(), i, key, fp, id, input.Expires, time.Duration(input.Grace)*time.Second)
	}
	if e != nil {
		respondErr(w, e)
		return
	}
	if token != "" {
		// The token joins the response only here; the stored replay holds null.
		var body map[string]any
		if json.Unmarshal(result.Body, &body) != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		body["token"] = token
		result.Body, e = json.Marshal(body)
		if e != nil {
			respondErr(w, e)
			return
		}
	}
	writeLifecycleResult(w, result)
}
