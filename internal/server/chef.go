// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/chefcb"
	"ctlplne.dev/cratectl/internal/store"
)

// chef serves a hosted Supermarket subset for Berkshelf (ADR 0118).
func (s *Server) chef(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.chefProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if c, ok := chefcb.ParseArchivePath(p); ok {
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", "PUT")
			fail(w, 405, "method_not_allowed", "Publish a cookbook with PUT; download it from api/v1/cookbooks/NAME/versions/VERSION/download.")
			return
		}
		s.publishChefCookbook(w, r, i, repo, c, p)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the repository with GET.")
		return
	}
	if p == "universe" {
		var cookbooks []store.Artifact
		var err error
		if group {
			cookbooks, err = s.DB.ChefGroupUniverse(r.Context(), i, repo.Name, repo.SourceRevision, s.NativeVersionLimit)
		} else {
			cookbooks, err = s.DB.ChefUniverse(r.Context(), i, repo.Name, s.NativeVersionLimit)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		universe := map[string]map[string]any{}
		for _, a := range cookbooks {
			_, m, err := store.ValidateChefArtifact(a)
			if err != nil {
				respondErr(w, store.ErrConflict)
				return
			}
			if universe[m.Name] == nil {
				universe[m.Name] = map[string]any{}
			}
			dependencies := m.Dependencies
			if dependencies == nil {
				dependencies = map[string]string{}
			}
			universe[m.Name][m.Version] = map[string]any{"endpoint_priority": 0, "platforms": map[string]string{}, "dependencies": dependencies,
				"location_type": "opscode", "location_path": "/api/v1"}
		}
		if group {
			proxied, err := s.chefGroupProxyUniverse(r.Context(), i, repo, universe, forceRefresh(r))
			if err != nil {
				respondErr(w, err)
				return
			}
			for name, versions := range proxied {
				universe[name] = versions
			}
		}
		writeJSON(w, http.StatusOK, universe)
		return
	}
	parts := strings.Split(p, "/")
	if len(parts) < 6 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "cookbooks" || parts[4] != "versions" || len(parts) > 7 || len(parts) == 7 && parts[6] != "download" {
		respondErr(w, store.ErrNotFound)
		return
	}
	// The Supermarket API spells versions with underscores (1_2_0).
	c := chefcb.Coordinate{Name: parts[3], Version: strings.ReplaceAll(parts[5], "_", ".")}
	if !chefcb.ValidName(c.Name) || !chefcb.ValidVersion(c.Version) {
		respondErr(w, store.ErrNotFound)
		return
	}
	var archive store.Artifact
	var owner store.Repository
	var err error
	if group {
		archive, owner, err = s.DB.ChefGroupCookbookVersion(r.Context(), i, repo.Name, c, repo.SourceRevision)
		if errors.Is(err, store.ErrNotFound) {
			// No hosted member owns the cookbook: the proxy member that
			// answers for it serves the version under the group's review.
			proxy, universe, perr := s.chefGroupProxy(r.Context(), i, repo, c.Name, forceRefresh(r))
			if perr == nil {
				s.chefProxyVersion(w, r, i, proxy, universe, c, len(parts) == 7, &repo)
				return
			}
			err = perr
		}
	} else {
		archive, err = s.DB.ChefCookbookVersion(r.Context(), i, repo.Name, c)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if len(parts) == 7 {
		if group {
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: archive, source: owner,
				groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		s.serveArtifact(w, r, i, repo, archive.Path)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": c.Version, "cookbook": "cookbooks/" + c.Name,
		"file": "cookbooks/" + c.Name + "/versions/" + strings.ReplaceAll(c.Version, ".", "_") + "/download", "average_rating": nil, "license": ""})
}

// publishChefCookbook stores a cookbook whose metadata.json declares the
// path's name and version.
func (s *Server) publishChefCookbook(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c chefcb.Coordinate, p string) {
	if r.ContentLength > chefcb.MaxArchiveBytes {
		fail(w, 413, "chef_cookbook_budget", "Reduce the cookbook archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, chefcb.MaxArchiveBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "chef_cookbook_budget", "Reduce the cookbook archive within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	document, err := chefcb.Inspect(ctx, file, c)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_chef_cookbook", "Upload a gzip tar with one top-level directory whose metadata.json names this cookbook and version.")
		return
	}
	metadata, err := json.Marshal(store.ChefCookbook{Metadata: document, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishChefCookbook(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.ChefArchiveMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
