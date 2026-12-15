// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"ctlplne.dev/cratectl/internal/store"
)

// builds serves PUT /api/v1/builds (build-info ingestion), GET
// /api/v1/builds?name=&number= and GET /api/v1/graph?digest=&depth=.
func (s *Server) builds(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "builds" && p != "graph" && p != "impact" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	query := r.URL.Query()
	switch {
	case p == "builds" && r.Method == http.MethodPut:
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		var info store.BuildInfo
		// Build-info documents carry many fields cratectl does not keep;
		// unknown fields are ignored, the kept ones validated.
		if err != nil || json.Unmarshal(data, &info) != nil {
			fail(w, 400, "invalid_build_info", "Send build-info JSON: name, number, started, vcs, agent, properties and modules with artifacts and dependencies (sha256) in at most 4 MiB.")
			return true
		}
		build, err := s.DB.RecordBuild(r.Context(), i, info)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 201, build)
	case p == "builds" && r.Method == http.MethodGet:
		build, err := s.DB.BuildByNumber(r.Context(), i, query.Get("name"), query.Get("number"))
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, build)
	case p == "graph" && r.Method == http.MethodGet:
		depth := 3
		if v := query.Get("depth"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				fail(w, 400, "invalid_graph", "Use a depth of 1–8.")
				return true
			}
			depth = n
		}
		graph, err := s.DB.DependencyGraph(r.Context(), i, query.Get("digest"), depth)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, graph)
	case p == "impact" && r.Method == http.MethodGet:
		depth := 3
		if v := query.Get("depth"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				fail(w, 400, "invalid_impact", "Use a depth of 1–8.")
				return true
			}
			depth = n
		}
		impact, err := s.DB.ImpactOf(r.Context(), i, query.Get("vulnerability"), depth)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, impact)
	default:
		fail(w, 405, "method_not_allowed", "Record builds with PUT; read builds and graphs with GET.")
	}
	return true
}
