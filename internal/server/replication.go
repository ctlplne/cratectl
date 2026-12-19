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
	if err == nil && !store.ReplicableSource(repo) {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	var resolved resolvedArtifact
	if repo.Mode == "proxy" {
		// A proxy's feed names its cached files at their hosted paths (ADR
		// 0197): serve the stored copy under the proxy's current policy, never
		// fetching from its upstream.
		var stored store.Artifact
		if stored, err = s.DB.ProxyStoredFile(r.Context(), i, repo.Name, values.Get("path")); err == nil {
			resolved = resolvedArtifact{artifact: stored, source: repo}
		}
	} else if repo.Mode == "group" {
		// A group's feed names the archives its hosted members own (ADR
		// 0202): serve each from its owner, bound to the group's revision and
		// review as the group's own download is.
		var stored store.Artifact
		var owner store.Repository
		if stored, owner, err = s.DB.GroupReplicaArtifact(r.Context(), i, repo, values.Get("path")); err == nil {
			resolved = resolvedArtifact{artifact: stored, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}}
		}
	} else {
		resolved, err = s.resolve(r.Context(), i, repo, values.Get("path"), false)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Cratectl-Digest", resolved.artifact.Digest)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// replicationState serves a source repository's side state that artifact
// rows do not carry: npm dist-tags, ordered by package and tag after
// "PACKAGE TAG" (ADR 0109).
func (s *Server) replicationState(w http.ResponseWriter, r *http.Request, i store.Identity, repo string) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	limit := store.ReplicationPageLimit
	for key, list := range values {
		if err != nil || len(list) != 1 || key != "after" && key != "limit" {
			err = store.ErrConflict
		}
	}
	if raw := values.Get("limit"); err == nil && raw != "" {
		limit, err = strconv.Atoi(raw)
	}
	afterPackage, afterTag, _ := strings.Cut(values.Get("after"), " ")
	if err != nil || limit < 1 || limit > store.ReplicationPageLimit {
		fail(w, 400, "invalid_replication_page", "Use after=PACKAGE TAG from the previous page and a limit of 1 to 500.")
		return
	}
	tags, more, err := s.DB.ReplicationTags(r.Context(), i, repo, afterPackage, afterTag, limit)
	if err != nil {
		respondErr(w, err)
		return
	}
	page := map[string]any{"tags": tags, "more": more}
	if more && len(tags) > 0 {
		page["next"] = tags[len(tags)-1].Package + " " + tags[len(tags)-1].Tag
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, page)
}
