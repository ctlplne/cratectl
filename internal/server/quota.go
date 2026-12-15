// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// quotaManagement serves a repository's usage (GET .../usage) and its
// administrator-set quota (PUT .../quota).
func (s *Server) quotaManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/")
	if !ok || action != "usage" && action != "quota" || !store.Name.MatchString(repo) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case action == "usage" && r.Method == http.MethodGet:
		usage, err := s.DB.RepositoryUsageOf(r.Context(), i, repo)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, usage)
	case action == "quota" && r.Method == http.MethodPut:
		var q store.RepositoryQuota
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		if err != nil || decoder.Decode(&q) != nil {
			fail(w, 400, "invalid_quota", "Send {\"max_bytes\": N, \"max_artifacts\": N}; zero removes a limit.")
			return true
		}
		usage, err := s.DB.SetRepositoryQuota(r.Context(), i, repo, q)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, usage)
	default:
		fail(w, 405, "method_not_allowed", "Read usage with GET; set the quota with PUT.")
	}
	return true
}
