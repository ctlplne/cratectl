// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/store"
)

// JF CLI searches plugins by the property that holds their name.
const (
	pluginSearchEndpoint = "/artifactory/api/search/prop"
	pluginNameProperty   = "agentplugins.name"
	// pluginSearchRepositories bounds one search.
	pluginSearchRepositories = 50
)

var pluginSearchPattern = regexp.MustCompile(`^[ -~]{1,130}$`)

// pluginSearch reads a search for a name, in which * stands for any text, and
// for the repositories to look in. None means all that the caller may read.
func pluginSearch(raw string) (pattern string, repositories []string, ok bool) {
	query, err := url.ParseQuery(raw)
	if err != nil || len(query[pluginNameProperty]) != 1 || len(query["repos"]) > 1 || len(query) > 2 || len(query) == 2 && !query.Has("repos") {
		return "", nil, false
	}
	pattern = query.Get(pluginNameProperty)
	if query.Has("repos") {
		repositories = strings.Split(query.Get("repos"), ",")
	}
	for _, name := range repositories {
		if !store.Name.MatchString(name) {
			return "", nil, false
		}
	}
	return pattern, repositories, pluginSearchPattern.MatchString(pattern) && len(repositories) <= pluginSearchRepositories
}

// pluginNameMatches compares the whole name. Only * has a meaning of its own.
func pluginNameMatches(pattern, name string) bool {
	if strings.ContainsAny(pattern, `?[]\/`) {
		return false
	}
	matched, err := path.Match(pattern, name)
	return err == nil && matched
}

// agentPluginLatest lists the newest visible release of each plugin, for one
// harness or, with none, for all.
func (s *Server) agentPluginLatest(ctx context.Context, i store.Identity, repo store.Repository, harness string, force bool) ([]store.AgentPluginEntry, error) {
	if repo.Mode == "proxy" {
		return s.agentPluginRemoteIndex(ctx, i, repo, harness, force)
	}
	return s.DB.AgentPluginIndex(ctx, i, repo, harness, "", s.NativeVersionLimit, s.NativeMetadataBytes)
}

// pluginRepositories are the named plugin repositories, or all that the caller
// may read. It refuses more than one search may cover.
func (s *Server) pluginRepositories(ctx context.Context, i store.Identity, names []string) ([]store.Repository, error) {
	found := []store.Repository{}
	for _, name := range names {
		repo, err := s.DB.Repository(ctx, i, name)
		if err != nil {
			return nil, err
		}
		if repo.Format != store.AgentPluginsFormat {
			return nil, store.ErrNotFound
		}
		found = append(found, repo)
	}
	for page := (store.ListRequest{Query: store.AgentPluginsFormat, Limit: 200}); len(names) == 0; {
		listed, window, err := s.DB.RepositoryPage(ctx, i, page)
		if err != nil {
			return nil, err
		}
		for _, repo := range listed {
			if repo.Format == store.AgentPluginsFormat {
				found = append(found, repo)
			}
		}
		if len(found) > pluginSearchRepositories {
			return nil, store.ErrMetadataLimit
		}
		if !window.More {
			break
		}
		page.Key = window.Last
	}
	return found, nil
}

func (s *Server) agentPluginSearch(w http.ResponseWriter, r *http.Request, i store.Identity) {
	w.Header().Set("Cache-Control", "private, no-cache")
	pattern, names, ok := pluginSearch(r.URL.RawQuery)
	if r.Method != http.MethodGet || !ok {
		fail(w, 400, "unsupported_plugin_search", "Search for one plugin name, in which * stands for any text, and name at most 50 repositories.")
		return
	}
	repositories, err := s.pluginRepositories(r.Context(), i, names)
	if err != nil {
		respondErr(w, err)
		return
	}
	type hit struct {
		URI string `json:"uri"`
	}
	hits, size := []hit{}, 0
	for _, repo := range repositories {
		// A listing shows a repository's settings only to administrators.
		if len(names) == 0 {
			if repo, err = s.DB.Repository(r.Context(), i, repo.Name); err != nil {
				respondErr(w, err)
				return
			}
		}
		entries, err := s.agentPluginLatest(r.Context(), i, repo, "", false)
		if err != nil {
			respondErr(w, err)
			return
		}
		for _, e := range entries {
			if pluginNameMatches(pattern, e.Name) {
				hits = append(hits, hit{s.PublicURL + "/artifactory/api/storage/" + repo.Name + "/" + e.Path()})
				size += len(hits[len(hits)-1].URI) + 10
			}
		}
		if int64(size) > s.NativeMetadataBytes {
			respondErr(w, store.ErrMetadataLimit)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"results": hits})
}

// agentPluginProperties describes one release that the caller may download.
func (s *Server) agentPluginProperties(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c agentplugins.Coordinate) {
	entries, err := s.agentPluginVersions(r.Context(), i, repo, c.Name)
	if err != nil {
		respondErr(w, err)
		return
	}
	for _, e := range entries {
		if e.Coordinate != c {
			continue
		}
		properties := map[string][]string{pluginNameProperty: {e.Name}, "agentplugins.version": {e.Version}}
		if e.Description != "" {
			properties["agentplugins.description"] = []string{e.Description}
		}
		writeJSON(w, 200, map[string]any{"uri": s.PublicURL + "/artifactory/api/storage/" + repo.Name + "/" + e.Path(), "properties": properties})
		return
	}
	respondErr(w, store.ErrNotFound)
}
