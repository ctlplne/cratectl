// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/chefcb"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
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
	if !group && (p == "api/v1/search" || len(parts) == 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "cookbooks") {
		s.chefSupermarket(w, r, i, repo, parts)
		return
	}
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

// chefSupermarket serves the Supermarket's cookbook search (GET
// api/v1/search?q=Q, with start and items) and one cookbook (GET
// api/v1/cookbooks/NAME) for a hosted repository, as knife supermarket search
// and show read them. A cookbook matches when its name or description
// contains Q, ignoring case; each is described by its newest consumable
// version, under the decisions, review and lifecycle the universe applies.
func (s *Server) chefSupermarket(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, parts []string) {
	q := r.URL.Query()
	query := strings.ToLower(q.Get("q"))
	one := len(parts) == 4
	if one && !chefcb.ValidName(parts[3]) || len(query) > 256 {
		respondErr(w, store.ErrNotFound)
		return
	}
	start, items := 0, 10
	for key, target := range map[string]*int{"start": &start, "items": &items} {
		if v := q.Get(key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || key == "items" && (n < 1 || n > 100) {
				fail(w, 400, "invalid_"+key, "Ask for 1 to 100 items from a non-negative start.")
				return
			}
			*target = n
		}
	}
	cookbooks, err := s.DB.ChefUniverse(r.Context(), i, repo.Name, s.NativeVersionLimit)
	if err != nil {
		respondErr(w, err)
		return
	}
	type described struct {
		version     *semver.Version
		versions    []*semver.Version
		description string
		maintainer  string
	}
	found := map[string]*described{}
	for _, a := range cookbooks {
		stored, m, err := store.ValidateChefArtifact(a)
		version, verr := semver.NewVersion(m.Version)
		if err != nil || verr != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		var about struct{ Description, Maintainer string }
		_ = json.Unmarshal(stored.Metadata, &about)
		if one && m.Name != parts[3] || !one && !strings.Contains(strings.ToLower(m.Name), query) && !strings.Contains(strings.ToLower(about.Description), query) {
			continue
		}
		d := found[m.Name]
		if d == nil {
			d = &described{}
			found[m.Name] = d
		}
		d.versions = append(d.versions, version)
		if d.version == nil || version.GreaterThan(d.version) {
			d.version, d.description, d.maintainer = version, about.Description, about.Maintainer
		}
	}
	cookbook := func(name string) string { return s.url("/chef/" + repo.Name + "/api/v1/cookbooks/" + name) }
	if one {
		d := found[parts[3]]
		if d == nil {
			respondErr(w, store.ErrNotFound)
			return
		}
		slices.SortFunc(d.versions, func(a, b *semver.Version) int { return b.Compare(a) })
		versions := make([]string, 0, len(d.versions))
		for _, v := range d.versions {
			versions = append(versions, cookbook(parts[3])+"/versions/"+strings.ReplaceAll(v.Original(), ".", "_"))
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": parts[3], "maintainer": d.maintainer, "description": d.description, "category": "Other",
			"latest_version": versions[0], "external_url": "", "source_url": "", "issues_url": "", "average_rating": nil, "deprecated": false, "versions": versions})
		return
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	slices.Sort(names)
	results := []map[string]any{}
	for n := start; n < len(names) && len(results) < items; n++ {
		d := found[names[n]]
		results = append(results, map[string]any{"cookbook_name": names[n], "cookbook_description": d.description, "cookbook_maintainer": d.maintainer,
			"cookbook": cookbook(names[n])})
	}
	writeJSON(w, http.StatusOK, map[string]any{"start": start, "total": len(names), "items": results})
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
