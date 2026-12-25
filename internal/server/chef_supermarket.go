// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/chefcb"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
)

const (
	chefGrantScope    = "chef-supermarket-link"
	chefGrantLifetime = 5 * time.Minute
)

// chefLink is the address of a document or archive that its reader may follow
// without the credential, for five minutes. knife keeps the credential in the
// address of the Supermarket and follows the addresses in the answers as they
// are. What comes after the token is there for people to read.
func (s *Server) chefLink(i store.Identity, repo store.Repository, p string) string {
	token, err := s.PaginationKey.SealGrant(chefGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, p}, time.Now().Add(chefGrantLifetime))
	if err != nil {
		// Without a shared key the reader has to send the credential.
		return s.url("/chef/" + repo.Name + "/" + p)
	}
	return s.url("/chef/_grant/" + token + "/" + repo.Name + "/" + p)
}

// serveChefGrant answers a link as the reader it was made for. Every read checks
// the credential, the grant and the policy as they are now.
func (s *Server) serveChefGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, _, ok := strings.Cut(rest, "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the repository with GET.")
		return
	}
	fields, err := s.PaginationKey.OpenGrant(chefGrantScope, token, time.Now())
	if !ok || err != nil || len(fields) != 6 {
		fail(w, 404, "not_found", "Ask the repository for the cookbook again.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3]}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err == nil && repo.Format != store.ChefFormat {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.chef(w, r, i, repo, fields[5])
}

func chefVersionPath(name, version string) string {
	return "api/v1/cookbooks/" + name + "/versions/" + strings.ReplaceAll(version, ".", "_")
}

// chefVersion describes one version, whose archive Berkshelf and knife fetch
// from the address in it.
func (s *Server) chefVersion(w http.ResponseWriter, i store.Identity, repo store.Repository, c chefcb.Coordinate) {
	writeJSON(w, http.StatusOK, map[string]any{"version": c.Version, "cookbook": s.url("/chef/" + repo.Name + "/api/v1/cookbooks/" + c.Name),
		"file": s.chefLink(i, repo, chefVersionPath(c.Name, c.Version)+"/download"), "average_rating": nil, "license": ""})
}

// chefCookbook is what a Supermarket says about one cookbook: its versions, the
// newest first, and how the newest describes itself.
type chefCookbook struct {
	versions                []*semver.Version
	newest                  *semver.Version
	description, maintainer string
}

// chefCookbooks are the cookbooks that a repository offers this reader. The
// catalog of a proxy's source describes none of them.
func (s *Server) chefCookbooks(ctx context.Context, i store.Identity, repo store.Repository, force bool) (map[string]*chefCookbook, error) {
	found := map[string]*chefCookbook{}
	add := func(name, number, description, maintainer string) error {
		version, err := semver.NewVersion(number)
		if err != nil {
			return store.ErrConflict
		}
		c := found[name]
		if c == nil {
			c = &chefCookbook{}
			found[name] = c
		}
		if c.newest == nil || version.GreaterThan(c.newest) {
			c.newest, c.description, c.maintainer = version, description, maintainer
		}
		c.versions = append(c.versions, version)
		return nil
	}
	var stored []store.Artifact
	var err error
	switch repo.Mode {
	case "hosted":
		stored, err = s.DB.ChefUniverse(ctx, i, repo.Name, s.NativeVersionLimit)
	case "group":
		stored, err = s.DB.ChefGroupUniverse(ctx, i, repo.Name, repo.SourceRevision, s.NativeVersionLimit)
	}
	if err != nil {
		return nil, err
	}
	for _, a := range stored {
		archive, m, err := store.ValidateChefArtifact(a)
		if err != nil {
			return nil, store.ErrConflict
		}
		var about struct{ Description, Maintainer string }
		_ = json.Unmarshal(archive.Metadata, &about)
		if err := add(m.Name, m.Version, about.Description, about.Maintainer); err != nil {
			return nil, err
		}
	}
	if repo.Mode == "group" {
		hosted := map[string]map[string]any{}
		for name := range found {
			hosted[name] = nil
		}
		proxied, err := s.chefGroupProxyUniverse(ctx, i, repo, hosted, force)
		if err != nil {
			return nil, err
		}
		for name, versions := range proxied {
			for version := range versions {
				if err := add(name, version, "", ""); err != nil {
					return nil, err
				}
			}
		}
	}
	if repo.Mode == "proxy" {
		universe, err := s.chefProxyUniverse(ctx, i, repo, force)
		if err != nil {
			return nil, err
		}
		for name, versions := range universe {
			for version := range versions {
				if err := add(name, version, "", ""); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, c := range found {
		slices.SortFunc(c.versions, func(a, b *semver.Version) int { return b.Compare(a) })
	}
	return found, nil
}

// chefSupermarket answers the Supermarket's own pages, which knife supermarket
// search, list, show, download and install read: api/v1/search?q=,
// api/v1/cookbooks and api/v1/cookbooks/NAME. It reports false for any other
// address. A cookbook matches when its name or description contains the text,
// ignoring case.
func (s *Server) chefSupermarket(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) bool {
	name, one := strings.CutPrefix(p, "api/v1/cookbooks/")
	if one = one && !strings.Contains(name, "/"); !one && p != "api/v1/search" && p != "api/v1/cookbooks" {
		return false
	}
	q := r.URL.Query()
	query := strings.ToLower(q.Get("q"))
	if one && !chefcb.ValidName(name) || len(query) > 256 {
		respondErr(w, store.ErrNotFound)
		return true
	}
	if q.Get("order") != "" || q.Get("user") != "" {
		fail(w, 400, "unsupported_order", "List the cookbooks by name, of all owners.")
		return true
	}
	// knife asks for more items than there can be and reads no second page.
	start, items := 0, 10
	for key, target := range map[string]*int{"start": &start, "items": &items} {
		if v := q.Get(key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 1e9 || key == "items" && n < 1 {
				fail(w, 400, "invalid_"+key, "Ask for one or more items from a non-negative start.")
				return true
			}
			*target = n
		}
	}
	found, err := s.chefCookbooks(r.Context(), i, repo, forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return true
	}
	address := func(name string) string { return s.url("/chef/" + repo.Name + "/api/v1/cookbooks/" + name) }
	if one {
		c := found[name]
		if c == nil {
			respondErr(w, store.ErrNotFound)
			return true
		}
		versions := make([]string, 0, len(c.versions))
		for _, v := range c.versions {
			versions = append(versions, s.url("/chef/"+repo.Name+"/"+chefVersionPath(name, v.Original())))
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": name, "maintainer": c.maintainer, "description": c.description, "category": "Other",
			"latest_version": s.chefLink(i, repo, chefVersionPath(name, c.newest.Original())), "external_url": "", "source_url": "", "issues_url": "", "average_rating": nil, "deprecated": false, "versions": versions})
		return true
	}
	names := []string{}
	for name, c := range found {
		if strings.Contains(strings.ToLower(name), query) || strings.Contains(strings.ToLower(c.description), query) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	results, size := []map[string]any{}, int64(0)
	for n := start; n < len(names) && len(results) < items; n++ {
		c := found[names[n]]
		link := address(names[n])
		if size += int64(len(names[n]) + len(c.description) + len(c.maintainer) + len(link) + 100); size > s.NativeMetadataBytes {
			respondErr(w, store.ErrMetadataLimit)
			return true
		}
		results = append(results, map[string]any{"cookbook_name": names[n], "cookbook_description": c.description, "cookbook_maintainer": c.maintainer, "cookbook": link})
	}
	writeJSON(w, http.StatusOK, map[string]any{"start": start, "total": len(names), "items": results})
	return true
}
