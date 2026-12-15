// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const replicationDefaultPage = 200

// replicationIdentity names a repository of this installation without
// revealing its tenant: replicas compare identities to refuse loops.
func (s *Server) replicationIdentity(tenant, repo string) string {
	return crypt.Digest([]byte("cratectl-replication\x00" + strings.TrimRight(s.PublicURL, "/") + "\x00" + tenant + "\x00" + repo))
}

// replicationEntries serves one page of a source repository's replication
// feed (ADR 0109): every path in path order, with the content identity of
// each entry the caller may consume and a withdrawal reason for the rest.
func (s *Server) replicationEntries(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	limit := replicationDefaultPage
	for key, list := range values {
		if err != nil || len(list) != 1 || key != "after" && key != "limit" {
			err = store.ErrConflict
		}
	}
	if raw := values.Get("limit"); err == nil && raw != "" {
		limit, err = strconv.Atoi(raw)
	}
	after := values.Get("after")
	if err != nil || limit < 1 || limit > store.ReplicationPageLimit || after != "" && !ValidPath(after) {
		fail(w, 400, "invalid_replication_page", "Use after=PATH from the previous page and a limit of 1 to 500.")
		return
	}
	entries, more, err := s.DB.ReplicationEntries(r.Context(), i, repo, after, limit)
	if err != nil {
		managementPageError(w, err)
		return
	}
	page := map[string]any{"entries": entries, "more": more, "source": s.replicationIdentity(i.Tenant, repo)}
	if more && len(entries) > 0 {
		page["next"] = entries[len(entries)-1].Path
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, page)
}

// replicationContent serves the exact bytes of one present feed entry
// through the shared read path, so policy is checked again as bytes leave.
func (s *Server) replicationContent(w http.ResponseWriter, r *http.Request, i store.Identity, name string) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["path"]) != 1 || !ValidPath(values.Get("path")) {
		fail(w, 400, "invalid_path", "Choose one canonical artifact path.")
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, name)
	if err == nil && (repo.Mode != "hosted" || !store.ReplicableFormat(repo.Format)) {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved, err := s.resolve(r.Context(), i, repo, values.Get("path"), false)
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Cratectl-Digest", resolved.artifact.Digest)
	s.serveResolvedArtifact(w, r, i, resolved)
}
