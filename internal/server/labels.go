// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/store"
)

// labelManagement serves repository labels (GET and PUT .../labels), artifact
// properties (GET .../properties?path= and PUT .../properties), owners, grants
// (GET only) and path selectors.
func (s *Server) labelManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, ok := strings.CutPrefix(p, "repositories/")
	if !ok {
		return false
	}
	repo, action, ok := strings.Cut(rest, "/")
	grants := action == "grants" && r.Method == http.MethodGet
	if !ok || !grants && action != "labels" && action != "properties" && action != "owners" && action != "selectors" || !store.Name.MatchString(repo) {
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
		s.change(w, r, func(ctx context.Context) error { return s.DB.SetRepositoryLabels(ctx, i, repo, body.Labels) })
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
		s.change(w, r, func(ctx context.Context) error {
			return s.DB.SetArtifactProperties(ctx, i, repo, body.Path, body.Properties)
		})
	case action == "owners" && r.Method == http.MethodGet:
		owners, err := s.DB.RepositoryOwners(r.Context(), i, repo)
		if err != nil {
			respondErr(w, err)
			return true
		}
		teams, err := s.DB.RepositoryOwnerTeams(r.Context(), i, repo)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "owners": owners, "teams": teams})
	case action == "owners" && r.Method == http.MethodPut:
		// Teams, when sent, replace the owner teams; omitted, they stay.
		var body struct {
			Owners []string  `json:"owners"`
			Teams  *[]string `json:"teams"`
		}
		if !decode(&body) || body.Owners == nil {
			fail(w, 400, "invalid_owners", "Send {\"owners\": [\"actor\"], \"teams\": [\"SCIM group\"]} with at most 32 of each.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error {
			return s.DB.SetRepositoryOwners(ctx, i, repo, body.Owners, body.Teams)
		})
	case grants:
		values, err := url.ParseQuery(r.URL.RawQuery)
		for key, value := range values {
			if len(value) != 1 || key != "cursor" && key != "limit" {
				err = store.ErrConflict
			}
		}
		limit := 100
		if raw := values.Get("limit"); err == nil && raw != "" {
			limit, err = strconv.Atoi(raw)
		}
		items, next := []store.Grant{}, ""
		if err == nil {
			items, next, err = s.DB.RepositoryGrants(r.Context(), i, repo, values.Get("cursor"), limit)
		} else {
			err = store.ErrConflict
		}
		if errors.Is(err, store.ErrConflict) {
			fail(w, 400, "invalid_query", "Send a limit from 1 to 1000 and, as cursor, the next of the page before.")
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, struct {
			Repository string        `json:"repository"`
			Items      []store.Grant `json:"items"`
			Next       string        `json:"next,omitempty"`
		}{repo, items, next})
	case action == "selectors" && r.Method == http.MethodGet && !r.URL.Query().Has("actor"):
		s.allSelectors(w, r, i, repo)
	case action == "selectors" && r.Method == http.MethodGet:
		actor := r.URL.Query().Get("actor")
		if !store.Name.MatchString(actor) {
			fail(w, 400, "invalid_actor", "Name one actor.")
			return true
		}
		selectors, err := s.DB.PathGrants(r.Context(), i, repo, actor)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"repository": repo, "actor": actor, "selectors": selectors})
	case action == "selectors" && r.Method == http.MethodPut:
		var body struct {
			Actor     string               `json:"actor"`
			Selectors []store.PathSelector `json:"selectors"`
		}
		if !decode(&body) || body.Selectors == nil || !store.Name.MatchString(body.Actor) {
			fail(w, 400, "invalid_selectors", "Send {\"actor\": ..., \"selectors\": [{\"selector\": \"dir/\", \"write\": false}]} with at most 32 relative selectors.")
			return true
		}
		s.change(w, r, func(ctx context.Context) error { return s.DB.SetPathGrants(ctx, i, repo, body.Actor, body.Selectors) })
	default:
		fail(w, 405, "method_not_allowed", "Read with GET; replace with PUT.")
	}
	return true
}

// allSelectors lists the selectors of every actor. An actor's name has no space,
// so a cursor is the last actor, a space and the last selector.
func (s *Server) allSelectors(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	limit, after := 100, store.ActorSelector{}
	values, err := url.ParseQuery(r.URL.RawQuery)
	for key, value := range values {
		if len(value) != 1 || key != "cursor" && key != "limit" {
			err = store.ErrConflict
		}
	}
	if raw := values.Get("limit"); err == nil && raw != "" {
		limit, err = strconv.Atoi(raw)
	}
	if cursor := values.Get("cursor"); err == nil && cursor != "" {
		var ok bool
		if after.Actor, after.Selector, ok = strings.Cut(cursor, " "); !ok || !store.Name.MatchString(after.Actor) {
			err = store.ErrConflict
		}
	}
	items, more := []store.ActorSelector{}, false
	if err == nil {
		items, more, err = s.DB.AllPathGrants(r.Context(), i, repo, after, limit)
	} else {
		err = store.ErrConflict
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, 400, "invalid_query", "Name one actor, or send a limit from 1 to 1000 and, as cursor, the next of the page before.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	next := ""
	if more {
		next = items[len(items)-1].Actor + " " + items[len(items)-1].Selector
	}
	writeJSON(w, http.StatusOK, struct {
		Repository string                `json:"repository"`
		Items      []store.ActorSelector `json:"items"`
		Next       string                `json:"next,omitempty"`
	}{repo, items, next})
}

// ownerMayManage lets a repository's owner change its grants and review
// policy through the management mutations; everything else needs an
// administrator.
func (s *Server) ownerMayManage(r *http.Request, i store.Identity, p string) bool {
	bits := strings.Split(p, "/")
	if len(bits) != 3 || bits[0] != "repositories" || !store.Name.MatchString(bits[1]) || bits[2] != "grants" && bits[2] != "policy" || r.Method != http.MethodPut {
		return false
	}
	owner, err := s.DB.IsRepositoryOwner(r.Context(), i, bits[1])
	return err == nil && owner
}
