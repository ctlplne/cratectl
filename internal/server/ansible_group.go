// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"net/http"
	"strings"

	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
)

// ansibleGroup serves a read-only Ansible group (ADR 0096): each collection
// comes from the hosted member that owns it, or, when no hosted member owns
// it, from the first proxy member whose source lists it, and every download
// URL is a locator pinned to that member's digest.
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
		if errors.Is(err, store.ErrNotFound) {
			if proxy, ok := s.ansibleGroupProxy(w, r, i, group, namespace, name); ok {
				s.ansibleProxy(w, r, i, proxy, base, p)
			}
			return
		}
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
					detail := s.ansibleVersionJSON(base, v)
					detail["download_url"] = s.url(base + galaxy.PinnedPath(namespace, name, v.Collection.Version, v.Digest))
					writeJSON(w, http.StatusOK, detail)
					return
				}
			}
			respondErr(w, store.ErrNotFound)
		}
	default:
		artifact, source, err := s.DB.AnsibleGroupArtifact(r.Context(), i, group.Name, p, group.SourceRevision)
		if namespace, name, _, _, pinned := galaxy.ParsePinnedPath(p); pinned && errors.Is(err, store.ErrNotFound) {
			if proxy, ok := s.ansibleGroupProxy(w, r, i, group, namespace, name); ok {
				s.ansibleProxy(w, r, i, proxy, base, p)
			}
			return
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
			groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
	}
}

// ansibleGroupProxy selects the proxy member that answers for a collection no
// hosted member owns: the first, in member order or as the namespace owner
// names it, whose source lists the collection. A proxy that cannot answer
// fails the request instead of passing the collection to a later member. It
// writes the response when it selects none.
func (s *Server) ansibleGroupProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, namespace, name string) (store.Repository, bool) {
	proxies, err := s.DB.AnsibleGroupProxies(r.Context(), i, group.Name, namespace, name, group.SourceRevision)
	if err == nil {
		err = store.ErrNotFound
	}
	for _, proxy := range proxies {
		if _, err = s.resolveProxy(r.Context(), i, proxy, store.AnsibleProxyCatalogPath(namespace, name), forceRefresh(r)); err == nil {
			return proxy, true
		}
		if !errors.Is(err, store.ErrNotFound) {
			break
		}
	}
	respondErr(w, err)
	return store.Repository{}, false
}
