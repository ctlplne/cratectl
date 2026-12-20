// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/nuget"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// NuGet registrations through proxies and groups (ADR 0215). PSResourceGet
// finds versions and their dependencies through a feed's registrations,
// which only hosted repositories served. A proxy serves registration entries
// for the versions its catalog lists under current policy: a version it has
// stored from that package's own nuspec, any other from the remote's
// registration catalog entry. A group serves the entries of the member that
// owns the ID. Every URL names the serving repository, so packages and
// dependencies resolve through it.

// maxRemoteRegistrationPages bounds the registration pages one index read
// follows.
const maxRemoteRegistrationPages = 64

// nugetServesRegistrations reports whether a proxy or group answers
// registrations: a group always, through whichever member owns an ID, and a
// proxy that names its remote's registration resource.
func nugetServesRegistrations(repo store.Repository) bool {
	return repo.Mode == "group" || repo.Mode == "proxy" && repo.Settings.NuGetRegistration != nil
}

func (s *Server) nugetRemoteRegistration(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p, root string) {
	req, ok := parseNuGetRegistration(p)
	if !ok || !nugetServesRegistrations(repo) {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	var entries []nugetRegistrationEntry
	var err error
	if repo.Mode == "group" {
		entries, err = s.nugetGroupEntries(r, i, repo, req.id, req.version, root)
	} else {
		entries, err = s.nugetProxyEntries(r, i, repo, req.id, req.version, root, nil)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.writeNuGetRegistration(ctx, w, r, root, req, entries)
}

// nugetGroupEntries builds a group's entries for an ID from the member that
// owns it, for the versions the group's view of that member lists, or only
// for the one version named.
func (s *Server) nugetGroupEntries(r *http.Request, i store.Identity, group store.Repository, id, version, root string) ([]nugetRegistrationEntry, error) {
	view, _, err := s.nugetGroupView(r, i, group, id, "")
	if err != nil {
		return nil, err
	}
	if view.Source.Mode == "proxy" {
		return s.nugetProxyEntries(r, i, view.Source, id, version, root, view.Versions)
	}
	visible, err := nugetVersionSet(view.Versions, version)
	if err != nil {
		return nil, err
	}
	artifacts, err := s.DB.NuGetRegistration(r.Context(), i, view.Source.Name, id, s.NativeVersionLimit, s.NativeMetadataBytes)
	if err != nil {
		return nil, err
	}
	entries := []nugetRegistrationEntry{}
	for _, a := range artifacts {
		key, catalog, entry, err := registrationEntry(r.Context(), root, a)
		if err != nil {
			return nil, err
		}
		if visible[key] {
			entries = append(entries, nugetRegistrationEntry{key, catalog, entry})
		}
	}
	return entries, nil
}

// nugetVersionSet keys listed versions, keeping only the one named when
// a single version is requested.
func nugetVersionSet(versions []string, only string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, version := range versions {
		key, err := nuget.VersionKey(version)
		if err != nil {
			return nil, store.ErrConflict
		}
		if only == "" || key == only {
			set[key] = true
		}
	}
	return set, nil
}

// nugetRemoteCatalog is the part of a remote registration catalog entry a
// proxy passes on.
type nugetRemoteCatalog struct {
	ID                       string          `json:"id"`
	Version                  string          `json:"version"`
	Listed                   *bool           `json:"listed"`
	Published                string          `json:"published"`
	RequireLicenseAcceptance bool            `json:"requireLicenseAcceptance"`
	Authors                  json.RawMessage `json:"authors"`
	Tags                     json.RawMessage `json:"tags"`
	Description              string          `json:"description"`
	Title                    string          `json:"title"`
	Summary                  string          `json:"summary"`
	Language                 string          `json:"language"`
	ProjectURL               string          `json:"projectUrl"`
	LicenseURL               string          `json:"licenseUrl"`
	IconURL                  string          `json:"iconUrl"`
	LicenseExpression        string          `json:"licenseExpression"`
	DependencyGroups         []struct {
		TargetFramework string `json:"targetFramework"`
		Dependencies    []struct {
			ID    string `json:"id"`
			Range string `json:"range"`
		} `json:"dependencies"`
	} `json:"dependencyGroups"`
}

// nugetProxyEntries builds a proxy's entries for an ID: the versions its
// catalog lists under current policy (or those a group lists), or only the
// one version named, with the proxy's package content and registration URLs
// under root. A version the
// proxy has stored is described by its own validated nuspec, as a hosted
// one is, so what a client resolves matches the bytes served and needs no
// origin request; any other is described by the remote's registration
// catalog entry, and one the remote does not describe has no entry.
func (s *Server) nugetProxyEntries(r *http.Request, i store.Identity, proxy store.Repository, id, version, root string, listed []string) ([]nugetRegistrationEntry, error) {
	ctx := r.Context()
	config := proxy.Settings.NuGetRegistration
	if config == nil {
		return nil, store.ErrNotFound
	}
	versions := listed
	if versions == nil {
		resolved, err := s.resolveProxy(ctx, i, proxy, store.NuGetProxyCatalogPath(id), forceRefresh(r))
		if err != nil {
			return nil, err
		}
		if len(resolved.admissions) != 1 {
			return nil, store.ErrBusy
		}
		if versions, err = s.DB.NuGetProxyVersions(ctx, i, proxy.Name, id, resolved.artifact, resolved.admissions[0].Generation, s.NativeVersionLimit, s.NativeMetadataBytes); err != nil {
			return nil, err
		}
	}
	visible, err := nugetVersionSet(versions, version)
	if err != nil {
		return nil, err
	}
	if len(visible) == 0 {
		return nil, store.ErrNotFound
	}
	keys := make([]string, 0, len(visible))
	for key := range visible {
		keys = append(keys, key)
	}
	stored, err := s.DB.NuGetProxyStored(ctx, i, proxy.Name, id, keys, s.NativeMetadataBytes)
	if err != nil {
		return nil, err
	}
	entries := []nugetRegistrationEntry{}
	for _, a := range stored {
		key, catalog, entry, err := registrationEntry(ctx, root, a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, nugetRegistrationEntry{key, catalog, entry})
	}
	if len(stored) == len(keys) {
		return entries, nil
	}
	remote, err := s.nugetRemoteCatalogs(ctx, i, *config, id)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		c, described := remote[key]
		if _, ok := stored[key]; ok || !described {
			continue
		}
		catalog, entry, ok := nugetProxyEntry(root, id, key, c)
		if !ok {
			return nil, errUpstream
		}
		entries = append(entries, nugetRegistrationEntry{key, catalog, entry})
	}
	return entries, nil
}

// nugetRemoteCatalogs reads a remote registration index for an ID, following
// pages that do not inline their leaves, into each version's catalog entry.
func (s *Server) nugetRemoteCatalogs(ctx context.Context, i store.Identity, config upstream.Config, id string) (map[string]nugetRemoteCatalog, error) {
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return nil, errUpstream
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return nil, errUpstream
	}
	defer endpoint.Close()
	type leaf struct {
		CatalogEntry json.RawMessage `json:"catalogEntry"`
	}
	type page struct {
		ID    string `json:"@id"`
		Items []leaf `json:"items"`
	}
	var index struct {
		Items []page `json:"items"`
	}
	if err := s.nugetRemoteJSON(ctx, endpoint, id+"/index.json", "", &index); err != nil {
		return nil, err
	}
	if len(index.Items) > maxRemoteRegistrationPages {
		return nil, store.ErrMetadataLimit
	}
	out := map[string]nugetRemoteCatalog{}
	for _, p := range index.Items {
		items := p.Items
		if items == nil {
			var full page
			if err := s.nugetRemoteJSON(ctx, endpoint, "", p.ID, &full); err != nil {
				return nil, err
			}
			items = full.Items
		}
		for _, l := range items {
			var c nugetRemoteCatalog
			if json.Unmarshal(l.CatalogEntry, &c) != nil {
				return nil, errUpstream
			}
			key, err := nuget.VersionKey(c.Version)
			if err != nil {
				return nil, errUpstream
			}
			if len(out) >= s.NativeVersionLimit {
				return nil, store.ErrMetadataLimit
			}
			out[key] = c
		}
	}
	return out, nil
}

// nugetRemoteJSON reads one bounded registration document, by path under the
// resource or by an absolute URL inside it.
func (s *Server) nugetRemoteJSON(ctx context.Context, endpoint *upstream.Endpoint, path, absolute string, into any) error {
	var response *http.Response
	var err error
	if absolute != "" {
		if u, parseErr := url.Parse(absolute); parseErr != nil || u.Fragment != "" || !endpoint.AllowsURL(absolute) {
			return errUpstream
		}
		response, err = endpoint.GetURL(ctx, absolute, nil)
	} else {
		response, err = endpoint.Get(ctx, path, nil)
	}
	if err != nil {
		return errUpstream
	}
	return s.nugetRemoteDecode(response, into)
}

// nugetRemoteDecode reads one bounded JSON document from a remote NuGet
// resource, decompressing gzip as nuget.org sends it, and closes the body.
func (s *Server) nugetRemoteDecode(response *http.Response, into any) error {
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return store.ErrNotFound
	case response.StatusCode != http.StatusOK:
		return errUpstream
	}
	limit := min(s.NativeMetadataBytes, 16<<20)
	var body io.Reader = io.LimitReader(response.Body, limit+1)
	switch response.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		unzipped, err := gzip.NewReader(body)
		if err != nil {
			return errUpstream
		}
		defer unzipped.Close()
		body = io.LimitReader(unzipped, limit+1)
	default:
		return errUpstream
	}
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) > limit {
		return store.ErrMetadataLimit
	}
	if json.Unmarshal(raw, into) != nil {
		return errUpstream
	}
	return nil
}

// nugetProxyEntry turns a remote catalog entry into the proxy's: the same ID
// and version, listing, publication time, descriptive fields and dependency
// groups, with every URL under root.
func nugetProxyEntry(root, id, key string, c nugetRemoteCatalog) (map[string]any, map[string]any, bool) {
	remoteID, err := nuget.IDKey(c.ID)
	if err != nil || remoteID != id || len(c.Version) > 128 || len(c.DependencyGroups) > 64 {
		return nil, nil, false
	}
	base := nugetRegistrationURL(root, id)
	content := root + "flat/" + url.PathEscape(id) + "/" + url.PathEscape(key) + "/" + url.PathEscape(id+"."+key+".nupkg")
	listed := c.Listed == nil || *c.Listed
	published := c.Published
	if _, err := time.Parse(time.RFC3339Nano, published); err != nil || published == "" {
		published = "1900-01-01T00:00:00Z"
	}
	catalog := map[string]any{"@id": base + url.PathEscape(key) + "/catalog.json", "id": c.ID, "version": c.Version, "listed": listed, "published": published,
		"packageContent": content, "requireLicenseAcceptance": c.RequireLicenseAcceptance}
	text := func(raw json.RawMessage, separator string) string {
		var one string
		if json.Unmarshal(raw, &one) == nil {
			return one
		}
		var many []string
		if json.Unmarshal(raw, &many) == nil {
			return strings.Join(many, separator)
		}
		return ""
	}
	nugetOptionalProperties(catalog, map[string]string{"authors": boundedString(text(c.Authors, ", "), 4096), "description": boundedString(c.Description, 16384),
		"title": boundedString(c.Title, 512), "summary": boundedString(c.Summary, 4096), "tags": boundedString(text(c.Tags, " "), 4096), "language": boundedString(c.Language, 64),
		"projecturl": c.ProjectURL, "licenseurl": c.LicenseURL, "iconurl": c.IconURL})
	if c.LicenseExpression != "" && len(c.LicenseExpression) <= 512 {
		catalog["licenseExpression"] = c.LicenseExpression
	}
	groups := []map[string]any{}
	for _, g := range c.DependencyGroups {
		if len(g.TargetFramework) > 256 || len(g.Dependencies) > 512 {
			return nil, nil, false
		}
		deps := []map[string]string{}
		for _, dep := range g.Dependencies {
			depKey, err := nuget.IDKey(dep.ID)
			if err != nil || len(dep.Range) > 256 || strings.ContainsAny(dep.Range, "\x00\n") {
				return nil, nil, false
			}
			rangeText := dep.Range
			if strings.TrimSpace(rangeText) == "" || strings.TrimSpace(rangeText) == "*" {
				rangeText = "[0.0.0, )"
			}
			deps = append(deps, map[string]string{"id": dep.ID, "range": rangeText, "registration": nugetRegistrationURL(root, depKey) + "index.json"})
		}
		group := map[string]any{"dependencies": deps}
		if g.TargetFramework != "" {
			group["targetFramework"] = g.TargetFramework
		}
		groups = append(groups, group)
	}
	catalog["dependencyGroups"] = groups
	entry := map[string]any{"@id": base + url.PathEscape(key) + ".json", "catalogEntry": catalog, "packageContent": content, "registration": base + "index.json"}
	return catalog, entry, true
}

func boundedString(s string, limit int) string {
	if len(s) > limit {
		return ""
	}
	return s
}
