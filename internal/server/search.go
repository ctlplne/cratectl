// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"ctlplne.dev/cratectl/internal/store"
)

// tenantSearch serves GET /api/v1/search?q=&limit=&cursor=: artifacts across
// every repository the caller can read, under each repository's own rules.
func (s *Server) tenantSearch(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "search" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(w, 405, "method_not_allowed", "Search with GET.")
		return true
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	limit := 100
	if err == nil && query.Get("limit") != "" {
		limit, err = strconv.Atoi(query.Get("limit"))
	}
	propertyKey, propertyValue := "", ""
	if err == nil && query.Get("property") != "" {
		propertyKey, propertyValue, err = store.ParseSelector(query.Get("property"))
	}
	// A package search names a package, optionally a version and format,
	// instead of q.
	packageName, version, format := query.Get("package"), query.Get("version"), query.Get("format")
	for _, field := range []string{"package", "version", "format"} {
		if len(query[field]) > 1 {
			err = store.ErrConflict
		}
	}
	if packageName == "" && (version != "" || format != "") || packageName != "" && query.Get("q") != "" ||
		format != "" && !slices.Contains(store.PackageSearchFormats(), format) {
		err = store.ErrConflict
	}
	if err != nil || query.Get("q") == "" && propertyKey == "" && packageName == "" || len(query["q"]) > 1 || len(query["property"]) > 1 || limit < 1 || limit > store.MaxSearchLimit {
		fail(w, 400, "invalid_search", "Send a q of at most 256 UTF-8 bytes or a package with an optional version and format, an optional property=KEY=VALUE selector, and a limit of 1–500.")
		return true
	}
	if s.PaginationKey == nil {
		fail(w, 503, "pagination_key_unavailable", "Configure a private pagination key and retry.")
		return true
	}
	scopeBytes, _ := json.Marshal([]string{"search-v1", i.Tenant, i.Actor, i.Role, i.CredentialHash, query.Get("q"), query.Get("property"), packageName, version, format})
	scope := string(scopeBytes)
	after := ""
	if cursor := query.Get("cursor"); cursor != "" {
		key, before, err := s.PaginationKey.Open(scope, cursor)
		if err != nil || before {
			fail(w, 400, "invalid_cursor", "Restart the search with the current credential and query.")
			return true
		}
		after = key
	}
	var items []store.Artifact
	var next string
	if packageName != "" {
		items, next, err = s.DB.SearchPackages(r.Context(), i, packageName, version, format, propertyKey, propertyValue, after, limit)
	} else {
		items, next, err = s.DB.SearchArtifacts(r.Context(), i, query.Get("q"), propertyKey, propertyValue, after, limit)
	}
	if err != nil {
		respondErr(w, err)
		return true
	}
	cursor := ""
	if next != "" {
		if cursor, err = s.PaginationKey.Seal(scope, next, false); err != nil {
			fail(w, 503, "pagination_cursor_failed", "Restart the search.")
			return true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": cursor})
	return true
}
