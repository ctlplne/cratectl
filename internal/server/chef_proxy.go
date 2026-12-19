// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/chefcb"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type chefProxyContextKey struct{}

type chefUniverseEntry struct {
	Dependencies map[string]string `json:"dependencies"`
	DownloadURL  string            `json:"download_url"`
}

// chefProxy serves a read-only Chef Supermarket proxy (ADR 0131): the
// upstream universe, cached under the cache policy and rewritten to point
// at the proxy, and cookbook archives fetched on demand.
func (s *Server) chefProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Chef proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	universe, err := s.chefProxyUniverse(ctx, i, repo, force && p == "universe")
	if err != nil {
		respondErr(w, err)
		return
	}
	if p == "universe" {
		out := map[string]map[string]any{}
		for name, versions := range universe {
			out[name] = map[string]any{}
			for version, entry := range versions {
				dependencies := entry.Dependencies
				if dependencies == nil {
					dependencies = map[string]string{}
				}
				out[name][version] = map[string]any{"endpoint_priority": 0, "platforms": map[string]string{}, "dependencies": dependencies,
					"location_type": "opscode", "location_path": "/api/v1"}
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	parts := strings.Split(p, "/")
	if len(parts) < 6 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "cookbooks" || parts[4] != "versions" || len(parts) > 7 || len(parts) == 7 && parts[6] != "download" {
		respondErr(w, store.ErrNotFound)
		return
	}
	s.chefProxyVersion(w, r, i, repo, universe, chefcb.Coordinate{Name: parts[3], Version: strings.ReplaceAll(parts[5], "_", ".")}, len(parts) == 7, nil)
}

// chefProxyVersion serves one listed version's metadata or archive from a
// proxy. Through a group, the archive is admitted with the group's revision
// and the group's review applies.
func (s *Server) chefProxyVersion(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, universe map[string]map[string]chefUniverseEntry, c chefcb.Coordinate, download bool, group *store.Repository) {
	ctx := r.Context()
	entry, listed := universe[c.Name][c.Version]
	if !chefcb.ValidName(c.Name) || !chefcb.ValidVersion(c.Version) || !listed {
		respondErr(w, store.ErrNotFound)
		return
	}
	if !download {
		writeJSON(w, http.StatusOK, map[string]any{"version": c.Version, "cookbook": "cookbooks/" + c.Name,
			"file": "cookbooks/" + c.Name + "/versions/" + strings.ReplaceAll(c.Version, ".", "_") + "/download", "average_rating": nil, "license": ""})
		return
	}
	source := entry.DownloadURL
	if source == "" {
		source = strings.TrimRight(repo.Settings.Upstream.URL, "/") + "/api/v1/cookbooks/" + c.Name + "/versions/" + strings.ReplaceAll(c.Version, ".", "_") + "/download"
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, chefProxyContextKey{}, source), i, repo, c.ArchivePath(), false)
	if err != nil {
		respondErr(w, err)
		return
	}
	if group != nil {
		resolved.groups, resolved.groupRevisions = []string{group.Name}, map[string]int64{group.Name: group.SourceRevision}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// chefGroupProxyUniverse returns the universe entries a group's proxy members
// add for cookbooks no hosted member owns: each cookbook from the first proxy
// member, in order, that its namespace owner allows and whose universe lists
// it. A cookbook a hosted member holds, even with no consumable version, is
// left out.
func (s *Server) chefGroupProxyUniverse(ctx context.Context, i store.Identity, group store.Repository, hosted map[string]map[string]any, force bool) (map[string]map[string]any, error) {
	proxies, err := s.DB.ChefGroupProxies(ctx, i, group.Name, "", group.SourceRevision)
	if err != nil || len(proxies) == 0 {
		return nil, err
	}
	chosen := map[string]map[string]any{}
	for _, proxy := range proxies {
		universe, err := s.chefProxyUniverse(ctx, i, proxy, force)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for name, versions := range universe {
			if _, taken := hosted[name]; taken || chosen[name] != nil || len(versions) == 0 || !slices.Contains(store.MembersForPath(group, "cookbooks/"+name+"/"), proxy.Name) {
				continue
			}
			out := map[string]any{}
			for version, entry := range versions {
				dependencies := entry.Dependencies
				if dependencies == nil {
					dependencies = map[string]string{}
				}
				out[version] = map[string]any{"endpoint_priority": 0, "platforms": map[string]string{}, "dependencies": dependencies,
					"location_type": "opscode", "location_path": "/api/v1"}
			}
			chosen[name] = out
		}
	}
	if len(chosen) > 0 {
		names := make([]string, 0, len(chosen))
		for name := range chosen {
			names = append(names, name)
		}
		owned, err := s.DB.ChefGroupOwnedCookbooks(ctx, i, group.Name, group.SourceRevision, names)
		if err != nil {
			return nil, err
		}
		for name := range owned {
			delete(chosen, name)
		}
	}
	return chosen, nil
}

// chefGroupProxy returns the proxy member that answers for a cookbook no
// hosted member of the group owns, with its universe: the first its
// namespace owner allows whose universe lists the cookbook.
func (s *Server) chefGroupProxy(ctx context.Context, i store.Identity, group store.Repository, name string, force bool) (store.Repository, map[string]map[string]chefUniverseEntry, error) {
	proxies, err := s.DB.ChefGroupProxies(ctx, i, group.Name, name, group.SourceRevision)
	if err != nil {
		return store.Repository{}, nil, err
	}
	for _, proxy := range proxies {
		universe, err := s.chefProxyUniverse(ctx, i, proxy, force)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.Repository{}, nil, err
		}
		if len(universe[name]) > 0 {
			return proxy, universe, nil
		}
	}
	return store.Repository{}, nil, store.ErrNotFound
}

func (s *Server) chefProxyUniverse(ctx context.Context, i store.Identity, repo store.Repository, force bool) (map[string]map[string]chefUniverseEntry, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, store.ChefUniversePath, force)
	if err != nil {
		return nil, err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var universe map[string]map[string]chefUniverseEntry
	if err := json.NewDecoder(io.LimitReader(file, store.MaxChefUniverseBytes)).Decode(&universe); err != nil {
		return nil, store.ErrConflict
	}
	for name, versions := range universe {
		for version := range versions {
			if !chefcb.ValidName(name) || !chefcb.ValidVersion(version) {
				delete(versions, version)
			}
		}
	}
	return universe, nil
}

func (s *Server) fillChefProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchChefProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchChefProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	config := *repo.Settings.Upstream
	c, archive := chefcb.ParseArchivePath(lease.Path)
	source, _ := ctx.Value(chefProxyContextKey{}).(string)
	if archive {
		if source == "" {
			return store.RetrievalResult{Failure: "upstream_universe_binding_changed"}
		}
		if _, err := downloadSource(repo, source); err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
	} else if lease.Path != store.ChefUniversePath {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	var response *http.Response
	var err error
	if archive {
		// A Supermarket download redirects to object storage; it is followed
		// only to a configured download source.
		var release func()
		response, release, err = s.getDelivery(ctx, i, repo, source, nil)
		defer release()
	} else {
		credential, credentialErr := s.credential(i.Tenant, config)
		if credentialErr != nil {
			return store.RetrievalResult{Failure: "upstream_credential_authority"}
		}
		endpoint, endpointErr := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if endpointErr != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
		defer endpoint.Close()
		// The public Supermarket marks its universe max-age=0; revalidating
		// with its validators avoids refetching megabytes on each request.
		response, err = endpoint.Get(ctx, "universe", http.Header{"Accept": {"application/json"}, "If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}})
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	revalidated := !archive && response.StatusCode == http.StatusNotModified
	if response.StatusCode != http.StatusOK && !revalidated {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: response.StatusCode, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, response.StatusCode); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	if !archive {
		result.ETag, result.Modified = response.Header.Get("ETag"), response.Header.Get("Last-Modified")
		if len(result.ETag) > 1024 || len(result.Modified) > 128 {
			result.Failure = "upstream_header_limit"
			return result
		}
	}
	if revalidated {
		return result
	}
	limit, media := int64(store.MaxChefUniverseBytes), store.ChefUniverseMedia
	if archive {
		limit, media = chefcb.MaxArchiveBytes, store.ChefArchiveMedia
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), "", response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size > limit {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	stored, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	defer stored.Close()
	if archive {
		if _, err := chefcb.Inspect(ctx, stored, c); err != nil {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	} else {
		var universe map[string]map[string]json.RawMessage
		if err := json.NewDecoder(io.LimitReader(stored, store.MaxChefUniverseBytes)).Decode(&universe); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
