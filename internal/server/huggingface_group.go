// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"

	"ctlplne.dev/cratectl/internal/hfhub"
	"ctlplne.dev/cratectl/internal/store"
)

// hfGroup serves a read-only Hub group (ADR 0111): each Hub repository comes
// from the member that owns it, under the group's and the owner's policy and
// the reader's own grants.
func (s *Server) hfGroup(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		hfFail(w, 405, "method_not_allowed", "", "A Hugging Face group is read-only; publish to a hosted member.")
		return
	}
	if s.hfGroupFromProxy(w, r, i, repo, p) {
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "api/whoami-v2":
		writeJSON(w, http.StatusOK, map[string]any{"type": "user", "name": i.Actor, "fullname": i.Actor, "orgs": []any{},
			"auth": map[string]any{"type": "access_token", "accessToken": map[string]string{"displayName": "cratectl tenant token", "role": "read"}}})
	case len(parts) >= 4 && parts[0] == "api" && (parts[1] == "models" || parts[1] == "datasets"):
		target, ok := hfRepoTarget(parts[1], parts[2], parts[3])
		if !ok {
			hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
			return
		}
		rest := parts[4:]
		switch {
		case len(rest) == 0 || len(rest) == 2 && rest[0] == "revision":
			revision := hfhub.Branch
			if len(rest) == 2 {
				revision = rest[1]
			}
			if rev, _, ok := s.hfGroupRevision(w, r, i, repo, target, revision); ok {
				s.writeHFInfo(w, r, i, target, rev)
			}
		case len(rest) >= 2 && rest[0] == "tree":
			dir := strings.Join(rest[2:], "/")
			if dir != "" && !hfhub.ValidPath(dir) {
				hfFail(w, 404, "not_found", "EntryNotFound", "Name a directory of this revision.")
				return
			}
			if rev, _, ok := s.hfGroupRevision(w, r, i, repo, target, rest[1]); ok {
				writeHFTree(w, r, rev, dir)
			}
		default:
			fail(w, 405, "method_not_allowed", "A Hugging Face group serves repository info, trees and files.")
		}
	case p == "api/models" || p == "api/datasets":
		fail(w, 405, "method_not_allowed", "A Hugging Face group does not list repositories; name one.")
	default:
		plural := "models"
		if len(parts) > 0 && parts[0] == "datasets" {
			plural, parts = "datasets", parts[1:]
		}
		if len(parts) >= 5 && parts[2] == "resolve" {
			target, ok := hfRepoTarget(plural, parts[0], parts[1])
			if !ok {
				hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
				return
			}
			s.hfGroupResolve(w, r, i, repo, target, parts[3], strings.Join(parts[4:], "/"))
			return
		}
		fail(w, 404, "not_found", "Use HF_ENDPOINT="+s.url("/huggingface/"+repo.Name)+" with huggingface_hub.")
	}
}

// hfGroupRevision resolves a revision from the owning member and reports a
// missing repository or revision the way the Hub does.
func (s *Server) hfGroupRevision(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, target hfTarget, revision string) (store.HFRevision, store.Repository, bool) {
	rev, owner, err := s.DB.HFGroupRevision(r.Context(), i, group.Name, target.kind, target.id, revision, group.SourceRevision)
	if err == nil {
		return rev, owner, true
	}
	if !errors.Is(err, store.ErrNotFound) {
		respondErr(w, err)
		return rev, owner, false
	}
	if revision != hfhub.Branch {
		if _, _, err := s.DB.HFGroupRevision(r.Context(), i, group.Name, target.kind, target.id, hfhub.Branch, group.SourceRevision); err == nil {
			hfFail(w, 404, "not_found", "RevisionNotFound", "Name the main branch or a consumable commit of this repository.")
			return rev, owner, false
		}
	}
	hfFail(w, 404, "not_found", "RepoNotFound", "No member holds a consumable revision of this repository.")
	return rev, owner, false
}

func (s *Server) hfGroupResolve(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, target hfTarget, revision, file string) {
	rev, _, ok := s.hfGroupRevision(w, r, i, group, target, revision)
	if !ok {
		return
	}
	w.Header().Set("X-Repo-Commit", rev.ID)
	f, found := rev.Commit.Lookup(file)
	if !hfhub.ValidPath(file) || !found {
		hfFail(w, 404, "not_found", "EntryNotFound", "This revision has no such file.")
		return
	}
	object, owner, err := s.DB.HFGroupObject(r.Context(), i, group.Name, target.kind, target.id, f.SHA256, group.SourceRevision)
	if err == nil && (object.Digest != f.SHA256 || object.Size != f.Size) {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	etag := f.BlobID
	if f.LFS {
		etag = f.SHA256
	}
	w.Header().Set("X-Linked-Etag", `"`+etag+`"`)
	w.Header().Set("X-Linked-Size", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(path.Base(file), `"`, "")+`"`)
	s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: object, source: owner,
		groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
}

// hfGroupVia carries the group a proxy member serves a request through.
type hfGroupVia struct{}

// hfGroupTarget names the Hub repository a group request is about.
func hfGroupTarget(p string) (hfTarget, bool) {
	parts := strings.Split(p, "/")
	if len(parts) >= 4 && parts[0] == "api" && (parts[1] == "models" || parts[1] == "datasets") {
		return hfRepoTarget(parts[1], parts[2], parts[3])
	}
	plural := "models"
	if len(parts) > 0 && parts[0] == "datasets" {
		plural, parts = "datasets", parts[1:]
	}
	if len(parts) >= 5 && parts[2] == "resolve" {
		return hfRepoTarget(plural, parts[0], parts[1])
	}
	return hfTarget{}, false
}

// hfGroupFromProxy answers a group's request about a Hub repository that no
// hosted member holds from the first proxy member whose upstream has it,
// through the group. It reports whether it answered.
func (s *Server) hfGroupFromProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, p string) bool {
	target, ok := hfGroupTarget(p)
	if !ok {
		return false
	}
	ctx := r.Context()
	owned, proxies, err := s.DB.HFGroupRoute(ctx, i, group.Name, target.kind, target.id, group.SourceRevision)
	if err != nil {
		respondErr(w, err)
		return true
	}
	if owned {
		return false
	}
	for _, proxy := range proxies {
		catalogPath, ok := store.HFProxyRevisionPath(target.kind, target.id, hfhub.Branch)
		if !ok {
			return false
		}
		_, err := s.resolveProxy(ctx, i, proxy, catalogPath, forceRefresh(r))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		s.hfProxy(w, r.WithContext(context.WithValue(ctx, hfGroupVia{}, group)), i, proxy, p)
		return true
	}
	return false
}
