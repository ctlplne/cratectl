// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
)

// ansibleGroup serves a read-only Ansible group (ADR 0096): each collection
// comes from the hosted member that owns it, and every download URL is a
// locator pinned to that member's digest.
func (s *Server) ansibleGroup(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, base, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An Ansible group is read-only; publish to a hosted member.")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "" || p == "api":
		writeJSON(w, http.StatusOK, map[string]any{"available_versions": map[string]string{"v3": "v3/"}, "current_version": "v3",
			"description": "cratectl Ansible collection group"})
	case len(parts) >= 4 && len(parts) <= 6 && parts[0] == "v3" && parts[1] == "collections":
		namespace, name := parts[2], parts[3]
		if !galaxy.ValidName(namespace) || !galaxy.ValidName(name) || len(parts) >= 5 && parts[4] != "versions" {
			respondErr(w, store.ErrNotFound)
			return
		}
		versions, err := s.DB.AnsibleGroupVersions(r.Context(), i, group.Name, namespace, name, group.SourceRevision, s.NativeVersionLimit)
		if err == nil && len(versions) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		ansibleSort(versions)
		switch len(parts) {
		case 4:
			writeJSON(w, http.StatusOK, ansibleCollectionJSON(base, versions))
		case 5:
			out := make([]map[string]any, 0, len(versions))
			for _, v := range versions {
				out = append(out, map[string]any{"version": v.Collection.Version, "href": ansibleVersionHref(base, v), "created_at": v.Created.UTC().Format(ansibleTimeLayout),
					"updated_at": v.Created.UTC().Format(ansibleTimeLayout)})
			}
			writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]int{"count": len(out)}, "links": map[string]any{"first": nil, "previous": nil, "next": nil, "last": nil}, "data": out})
		default:
			for _, v := range versions {
				if v.Collection.Version == parts[5] {
					detail := ansibleVersionJSON(base, v)
					detail["download_url"] = base + galaxy.PinnedPath(namespace, name, v.Collection.Version, v.Digest)
					writeJSON(w, http.StatusOK, detail)
					return
				}
			}
			respondErr(w, store.ErrNotFound)
		}
	default:
		artifact, source, err := s.DB.AnsibleGroupArtifact(r.Context(), i, group.Name, p, group.SourceRevision)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
			groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
	}
}
