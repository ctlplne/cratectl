// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"io"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// sbomManagement serves PUT and GET /api/v1/repositories/{repo}/sbom?path=
// (GET also takes format=spdx|cyclonedx and document=1 for the original).
func (s *Server) sbomManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/")
	if !ok || action != "sbom" || !store.Name.MatchString(repo) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	query := r.URL.Query()
	path := query.Get("path")
	if !ValidPath(path) {
		fail(w, 400, "invalid_path", "Name one artifact path.")
		return true
	}
	switch r.Method {
	case http.MethodPut:
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, store.MaxSBOMBytes))
		if err != nil {
			fail(w, 413, "sbom_too_large", "Send an SBOM of at most 16 MiB.")
			return true
		}
		sbom, err := s.DB.AttachSBOM(r.Context(), i, repo, path, raw)
		if err == store.ErrSBOM {
			fail(w, 400, "invalid_sbom", "Send an SPDX 2.x JSON, SPDX 3.0 JSON-LD or CycloneDX 1.x JSON SBOM with at most 20000 components.")
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 201, map[string]any{"repository": repo, "path": path, "artifact_digest": sbom.ArtifactDigest, "format": sbom.Format, "spec_version": sbom.SpecVersion, "document_sha256": sbom.DocumentSHA256, "components": len(sbom.Components)})
	case http.MethodGet:
		format := query.Get("format")
		if format != "spdx" && format != "cyclonedx" {
			fail(w, 400, "invalid_sbom_format", "Choose format=spdx or format=cyclonedx.")
			return true
		}
		document := query.Get("document") == "1"
		sbom, raw, err := s.DB.ArtifactSBOM(r.Context(), i, repo, path, format, document)
		if err != nil {
			respondErr(w, err)
			return true
		}
		if document {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Digest", "sha-256="+sbom.DocumentSHA256)
			w.WriteHeader(200)
			w.Write(raw)
			return true
		}
		writeJSON(w, 200, sbom)
	default:
		fail(w, 405, "method_not_allowed", "Attach with PUT; read with GET.")
	}
	return true
}
