// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// labelManagement serves repository labels (GET and PUT .../labels) and
// artifact properties (GET .../properties?path= and PUT .../properties).
func (s *Server) labelManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/")
	if !ok || action != "labels" && action != "properties" || !store.Name.MatchString(repo) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	decode := func(v any) bool {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		return err == nil && decoder.Decode(v) == nil
	}
	switch {
	case action == "labels" && r.Method == http.MethodGet:
		labels, err := s.DB.RepositoryLabels(r.Context(), i, repo)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "labels": labels})
	case action == "labels" && r.Method == http.MethodPut:
		var body struct {
			Labels map[string]string `json:"labels"`
		}
		if !decode(&body) || body.Labels == nil {
			fail(w, 400, "invalid_labels", "Send {\"labels\": {\"key\": \"value\"}} with at most 64 lowercase keys.")
			return true
		}
		if err := s.DB.SetRepositoryLabels(r.Context(), i, repo, body.Labels); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "labels": body.Labels})
	case action == "properties" && r.Method == http.MethodGet:
		path := r.URL.Query().Get("path")
		if !ValidPath(path) {
			fail(w, 400, "invalid_path", "Name one artifact path.")
			return true
		}
		properties, err := s.DB.ArtifactProperties(r.Context(), i, repo, path)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "path": path, "properties": properties})
	case action == "properties" && r.Method == http.MethodPut:
		var body struct {
			Path       string            `json:"path"`
			Properties map[string]string `json:"properties"`
		}
		if !decode(&body) || !ValidPath(body.Path) || body.Properties == nil {
			fail(w, 400, "invalid_properties", "Send {\"path\": ..., \"properties\": {\"key\": \"value\"}} with at most 64 lowercase keys.")
			return true
		}
		if !i.CanWrite() {
			respondErr(w, store.ErrDenied)
			return true
		}
		if err := s.DB.SetArtifactProperties(r.Context(), i, repo, body.Path, body.Properties); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "path": body.Path, "properties": body.Properties})
	default:
		fail(w, 405, "method_not_allowed", "Read with GET; replace with PUT.")
	}
	return true
}
