// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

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
		entries, err = s.nugetProxyEntries(r, i, repo, repo, req.id, req.version, root, nil)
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
	view, admissions, err := s.nugetGroupView(r, i, group, id, "")
	if err != nil {
		return nil, err
	}
	if view.Source.Mode == "proxy" {
		return s.nugetProxyEntries(r, i, group, view.Source, id, version, root, admissions)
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

// Prefer validated local nuspecs. Resolve the registration catalog only
// when a visible version lacks one, then reselect under current policy.
func (s *Server) nugetProxyEntries(r *http.Request, i store.Identity, serving, proxy store.Repository, id, version, root string, admissions []store.NativeAdmission) ([]nugetRegistrationEntry, error) {
	ctx := r.Context()
	if proxy.Settings.NuGetRegistration == nil {
		return nil, store.ErrNotFound
	}
	force := forceRefresh(r)
	if serving.Mode == "proxy" {
		resolved, err := s.resolveProxy(ctx, i, proxy, store.NuGetProxyCatalogPath(id), force)
		if err != nil {
			return nil, err
		}
		admissions = resolved.admissions
	}
	view, err := s.DB.NuGetProxyRegistration(ctx, i, serving, proxy, id, version, s.NativeVersionLimit, s.NativeMetadataBytes, admissions, false)
	if err != nil {
		return nil, err
	}
	for len(view.Stored) < len(view.Versions) {
		resolved, err := s.resolveProxy(ctx, i, proxy, store.NuGetRegistrationPath(id), force)
		if err != nil {
			return nil, err
		}
		view, err = s.DB.NuGetProxyRegistration(ctx, i, serving, proxy, id, version, s.NativeVersionLimit, s.NativeMetadataBytes, append(admissions, resolved.admissions...), true)
		if err != nil {
			return nil, err
		}
		// The flat index may have gained a version since the last
		// registration fill. Give the origin one chance to describe it.
		if force || resolved.cache != "hit" || !missingNuGetDescription(view) {
			break
		}
		force = true
	}
	entries := make([]nugetRegistrationEntry, 0, len(view.Versions))
	for _, key := range view.Versions {
		if a, ok := view.Stored[key]; ok {
			k, catalog, entry, err := registrationEntry(ctx, root, a)
			if err != nil {
				return nil, err
			}
			entries = append(entries, nugetRegistrationEntry{k, catalog, entry})
		} else if c, ok := view.Remote[key]; ok {
			catalog, entry, ok := nugetProxyEntry(root, id, key, c)
			if !ok {
				return nil, errUpstream
			}
			entries = append(entries, nugetRegistrationEntry{key, catalog, entry})
		}
	}
	return entries, nil
}

func missingNuGetDescription(view store.NuGetRegistrationView) bool {
	for _, key := range view.Versions {
		_, stored := view.Stored[key]
		_, described := view.Remote[key]
		if !stored && !described {
			return true
		}
	}
	return false
}

// fetchNuGetRegistration stages one normalized snapshot, never individual
// pages. Revalidation rereads every page since an index validator cannot
// validate separately hosted leaves. No stale catalog is admitted.
func (s *Server) fetchNuGetRegistration(ctx context.Context, i store.Identity, repo store.Repository, id string) store.RetrievalResult {
	config := repo.Settings.NuGetRegistration
	if config == nil {
		return store.RetrievalResult{Failure: "upstream_destination_rejected"}
	}
	credential, err := s.credential(i.Tenant, *config)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	type leaf struct {
		CatalogEntry json.RawMessage `json:"catalogEntry"`
	}
	type page struct {
		ID    string `json:"@id"`
		Count *int   `json:"count"`
		Items []leaf `json:"items"`
	}
	var index struct {
		Count *int   `json:"count"`
		Items []page `json:"items"`
	}
	started := time.Now()
	limit := min(s.NativeMetadataBytes, store.NuGetRegistrationLimit)
	remaining := limit
	response, err := endpoint.Get(ctx, id+"/index.json", nil)
	if err != nil {
		return store.RetrievalResult{Failure: "transient_upstream_failure"}
	}
	if response.StatusCode == http.StatusNotFound {
		response.Body.Close()
		negative := repo
		negative.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		fresh, _, err := cachePolicy(joinedCacheHeaders(response.Header), negative, store.Retrieval{}, response.StatusCode)
		if err != nil || len(response.Header.Values("Age")) > 1 || len(response.Header.Values("Expires")) > 1 {
			fresh = 0
		}
		return store.RetrievalResult{Status: response.StatusCode, FreshSeconds: fresh}
	}
	// Record both windows for operators, as for the flat index. The NuGet
	// catalog resolver still requires fresh metadata regardless of the
	// recorded stale window.
	result := store.RetrievalResult{FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	read := func(resp *http.Response, into any) bool {
		result.Status = resp.StatusCode
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			result.Failure = "upstream_rejected_request"
			if resp.StatusCode >= 500 {
				result.Failure = "transient_upstream_failure"
			}
			return false
		}
		fresh, stale, err := cachePolicy(joinedCacheHeaders(resp.Header), repo, store.Retrieval{}, resp.StatusCode)
		if err != nil {
			resp.Body.Close()
			result.Failure = "upstream_cache_policy_failure"
			return false
		}
		if len(resp.Header.Values("Age")) > 1 || len(resp.Header.Values("Expires")) > 1 {
			fresh, stale = 0, 0
		}
		result.FreshSeconds = min(result.FreshSeconds, fresh)
		result.StaleSeconds = min(result.StaleSeconds, stale)
		raw, err := readNuGetDocument(resp, remaining)
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			if err == store.ErrMetadataLimit {
				result.Failure = "upstream_metadata_budget"
			}
			return false
		}
		remaining -= int64(len(raw))
		if !validNuGetRegistrationJSON(raw) || json.Unmarshal(raw, into) != nil {
			result.Failure = "upstream_metadata_invalid"
			return false
		}
		return true
	}
	if !read(response, &index) {
		return result
	}
	invalid := store.RetrievalResult{Status: http.StatusOK, Failure: "upstream_metadata_invalid"}
	over := store.RetrievalResult{Status: http.StatusOK, Failure: "upstream_metadata_budget"}
	if index.Items == nil || index.Count != nil && *index.Count != len(index.Items) {
		return invalid
	}
	if len(index.Items) > maxRemoteRegistrationPages {
		return over
	}
	out := store.NuGetRegistrationIndex{ID: id, Authority: config.URL, Entries: map[string]nuget.RemoteCatalog{}}
	for _, p := range index.Items {
		items := p.Items
		if items == nil {
			u, err := url.Parse(p.ID)
			if err != nil || u.Fragment != "" || !endpoint.AllowsURL(p.ID) {
				return invalid
			}
			resp, err := endpoint.GetURL(ctx, p.ID, nil)
			if err != nil {
				return store.RetrievalResult{Failure: "transient_upstream_failure"}
			}
			var full page
			if !read(resp, &full) {
				return result
			}
			items = full.Items
			if items == nil || full.Count != nil && *full.Count != len(items) {
				return invalid
			}
		}
		if p.Count != nil && *p.Count != len(items) {
			return invalid
		}
		if len(items) > min(s.NativeVersionLimit, 10000)-len(out.Entries) {
			return over
		}
		for _, l := range items {
			var c nuget.RemoteCatalog
			if json.Unmarshal(l.CatalogEntry, &c) != nil {
				return invalid
			}
			key, err := nuget.VersionKey(c.Version)
			if _, seen := out.Entries[key]; seen || err != nil || !c.ValidFor(id, key) {
				return invalid
			}
			out.Entries[key] = c
		}
	}
	data, err := json.Marshal(out)
	if err != nil || int64(len(data)) > limit {
		return over
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.Metadata, result.MediaType = &object, data, store.NuGetRegistrationMedia
	elapsed := int(time.Since(started) / time.Second)
	result.StaleSeconds = max(0, result.StaleSeconds-max(0, elapsed-result.FreshSeconds))
	result.FreshSeconds = max(0, result.FreshSeconds-elapsed)
	return result
}

// Check structural cost before allocating typed page and dependency slices.
// Tiny array elements can expand considerably when decoded as Go structs.
func validNuGetRegistrationJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	depth := 0
	for range 1 << 20 {
		token, err := d.Token()
		if err != nil {
			return err == io.EOF && depth == 0
		}
		switch t := token.(type) {
		case string:
			if strings.ContainsRune(t, 0) {
				return false
			}
		case json.Delim:
			if t == '[' || t == '{' {
				depth++
				if depth > 64 {
					return false
				}
			} else {
				depth--
			}
		}
	}
	return false
}

// nugetRemoteDecode reads one bounded JSON document from a remote NuGet
// resource, decompressing gzip as nuget.org sends it, and closes the body.
func (s *Server) nugetRemoteDecode(response *http.Response, into any) error {
	raw, err := readNuGetDocument(response, min(s.NativeMetadataBytes, 16<<20))
	if err != nil {
		return err
	}
	if json.Unmarshal(raw, into) != nil {
		return errUpstream
	}
	return nil
}

func readNuGetDocument(response *http.Response, limit int64) ([]byte, error) {
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound:
		return nil, store.ErrNotFound
	case response.StatusCode != http.StatusOK:
		return nil, errUpstream
	}
	var body io.Reader = io.LimitReader(response.Body, limit+1)
	switch response.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		unzipped, err := gzip.NewReader(body)
		if err != nil {
			return nil, errUpstream
		}
		defer unzipped.Close()
		body = io.LimitReader(unzipped, limit+1)
	default:
		return nil, errUpstream
	}
	raw, err := io.ReadAll(body)
	if err != nil || int64(len(raw)) > limit {
		return nil, store.ErrMetadataLimit
	}
	return raw, nil
}

// nugetProxyEntry turns a remote catalog entry into the proxy's: the same ID
// and version, listing, publication time, descriptive fields and dependency
// groups, with every URL under root.
func nugetProxyEntry(root, id, key string, c nuget.RemoteCatalog) (map[string]any, map[string]any, bool) {
	if !c.ValidFor(id, key) {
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
		deps := []map[string]string{}
		for _, dep := range g.Dependencies {
			depKey, err := nuget.IDKey(dep.ID)
			if err != nil {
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
