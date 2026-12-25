// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"io"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// repositoryTemplates serves GET /api/v1/templates and GET, PUT and DELETE
// /api/v1/templates/{name}. Repositories are created from a template with
// POST /api/v1/repositories {"name": ..., "template": ...}.
func (s *Server) repositoryTemplates(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "templates" && !strings.HasPrefix(p, "templates/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	name := strings.TrimPrefix(strings.TrimPrefix(p, "templates"), "/")
	if p == "templates" {
		if r.Method != http.MethodGet {
			fail(w, 405, "method_not_allowed", "List templates with GET.")
			return true
		}
		templates, err := s.DB.RepositoryTemplates(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": templates})
		return true
	}
	if !store.Name.MatchString(name) {
		fail(w, 404, "not_found", "Name one template.")
		return true
	}
	switch r.Method {
	case http.MethodGet:
		t, err := s.DB.RepositoryTemplateByName(r.Context(), i, name)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, t)
	case http.MethodPut:
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		var body struct {
			Definition store.Repository     `json:"definition"`
			Labels     map[string]string    `json:"labels"`
			Access     store.TemplateAccess `json:"access"`
		}
		if err != nil || !decodeManagement(data, &body) {
			fail(w, 400, "invalid_template", "Send {\"definition\": {format, mode, access, require_review, settings}, \"labels\": {...}, \"access\": {\"grants\": [{actor, read, write}], \"owners\": [...]}} without a name.")
			return true
		}
		// The rest depends on how this server is configured, which a repeated
		// request does not.
		if i.Role == "admin" && s.repeated(w, r, i) {
			return true
		}
		if s.adapters[body.Definition.Format] == nil {
			fail(w, 400, "invalid_template", "Choose a supported repository format.")
			return true
		}
		upstreams := append([]upstream.Config{}, body.Definition.Settings.DownloadSources...)
		if body.Definition.Settings.Upstream != nil {
			upstreams = append(upstreams, *body.Definition.Settings.Upstream)
		}
		if body.Definition.Settings.OCITokenEndpoint != nil {
			upstreams = append(upstreams, *body.Definition.Settings.OCITokenEndpoint)
		}
		for _, source := range upstreams {
			if _, err := s.credential(i.Tenant, source); err != nil {
				fail(w, 400, "upstream_credential_authority", "Bind each upstream in the template to a tenant-scoped credential for its exact authority.")
				return true
			}
		}
		template := store.RepositoryTemplate{Name: name, Definition: body.Definition, Labels: body.Labels, Access: body.Access}
		if template.Labels == nil {
			template.Labels = map[string]string{}
		}
		if !store.ValidTemplate(template) {
			fail(w, 400, "invalid_template", "Send a valid repository definition without a name, bounded labels, and up to 64 grants (each to a distinct actor, with read, and write only with read) and 32 distinct owners.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			_, err := s.DB.SetRepositoryTemplate(ctx, i, template)
			return err
		})
	case http.MethodDelete:
		s.change(w, r, func(ctx context.Context) error { return s.DB.DeleteRepositoryTemplate(ctx, i, name) })
	default:
		fail(w, 405, "method_not_allowed", "Read with GET, replace with PUT, remove with DELETE.")
	}
	return true
}
