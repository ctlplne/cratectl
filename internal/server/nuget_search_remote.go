// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/nuget"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// NuGet search through proxies and groups (ADR 0216). A proxy that names
// its remote's search resource forwards a client's query to it and keeps,
// of each result, only the versions its flat container would list under
// current policy, under its own URLs. A group searches its members in
// order and lists each package ID once, described by the member that owns
// it and with the versions the group lists for it.

// maxGroupSearchWindow bounds how many results, skipped ones included, a
// group search assembles from its members.
const maxGroupSearchWindow = 1000

// nugetServesSearch reports whether a proxy or group answers searches: a
// group always, through its members, and a proxy that names its remote's
// search resource.
func nugetServesSearch(repo store.Repository) bool {
	return repo.Mode == "group" || repo.Mode == "proxy" && repo.Settings.NuGetSearch != nil
}

// nugetSearchHit is one package a search found: its descriptive values and
// the versions to list for it, in NuGet order.
type nugetSearchHit struct {
	idKey    string
	values   map[string]string
	versions []string
}

func (s *Server) nugetRemoteSearch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, root string) {
	if !nugetServesSearch(repo) {
		respondErr(w, store.ErrNotFound)
		return
	}
	q, err := parseNuGetSearch(r)
	if err != nil {
		respondErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	var hits []nugetSearchHit
	var total int64
	if repo.Mode == "group" {
		hits, total, err = s.nugetGroupSearch(r, i, repo, q)
	} else {
		hits, total, err = s.nugetProxySearch(ctx, i, repo, q)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	registrations := nugetServesRegistrations(repo)
	data := make([]map[string]any, 0, len(hits))
	for _, hit := range hits {
		data = append(data, nugetSearchResult(root, hit, registrations))
	}
	s.nugetJSON(w, r, map[string]any{"totalHits": total, "data": data})
}

// nugetSearchResult renders a hit as a search result whose version and
// registration URLs name the serving repository, as a hosted result's do.
// The latest listed version is the result's version. Download counts are
// not tracked.
func nugetSearchResult(root string, hit nugetSearchHit, registrations bool) map[string]any {
	base := nugetRegistrationURL(root, hit.idKey)
	result := map[string]any{"id": hit.values["id"], "version": hit.versions[len(hit.versions)-1]}
	if registrations {
		result["registration"] = base + "index.json"
	}
	nugetOptionalProperties(result, hit.values)
	versions := make([]map[string]any, 0, len(hit.versions))
	for _, version := range hit.versions {
		entry := map[string]any{"version": version, "downloads": 0}
		if key, err := nuget.VersionKey(version); err == nil && registrations {
			entry["@id"] = base + url.PathEscape(key) + ".json"
		}
		versions = append(versions, entry)
	}
	result["versions"] = versions
	return result
}

// nugetRemoteSearchPage is the part of a remote search response a proxy
// reads.
type nugetRemoteSearchPage struct {
	TotalHits *int64 `json:"totalHits"`
	Data      []struct {
		ID          string          `json:"id"`
		Title       string          `json:"title"`
		Description string          `json:"description"`
		Summary     string          `json:"summary"`
		IconURL     string          `json:"iconUrl"`
		LicenseURL  string          `json:"licenseUrl"`
		ProjectURL  string          `json:"projectUrl"`
		Tags        json.RawMessage `json:"tags"`
		Authors     json.RawMessage `json:"authors"`
		Versions    []struct {
			Version string `json:"version"`
		} `json:"versions"`
	} `json:"data"`
}

// nugetProxySearch forwards a search to the proxy's remote search resource
// and keeps, of each result, the versions current policy lists. A result
// left with none is dropped; the remote's total is reported as it stands.
func (s *Server) nugetProxySearch(ctx context.Context, i store.Identity, proxy store.Repository, q store.NuGetSearchRequest) ([]nugetSearchHit, int64, error) {
	config := proxy.Settings.NuGetSearch
	if config == nil {
		return nil, 0, store.ErrNotFound
	}
	credential, err := s.credential(i.Tenant, *config)
	if err != nil {
		return nil, 0, errUpstream
	}
	endpoint, err := upstream.New(*config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return nil, 0, errUpstream
	}
	defer endpoint.Close()
	query := url.Values{"q": {q.Query}, "skip": {strconv.Itoa(q.Skip)}, "take": {strconv.Itoa(q.Take)}, "prerelease": {strconv.FormatBool(q.Prerelease)}}
	if q.SemVer2 {
		query.Set("semVerLevel", "2.0.0")
	}
	response, err := endpoint.GetNuGetSearch(ctx, query)
	if err != nil {
		return nil, 0, errUpstream
	}
	var page nugetRemoteSearchPage
	if err := s.nugetRemoteDecode(response, &page); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, 0, errUpstream
		}
		return nil, 0, err
	}
	if page.TotalHits == nil || *page.TotalHits < 0 || page.Data == nil {
		return nil, 0, errUpstream
	}
	if len(page.Data) > q.Take {
		page.Data = page.Data[:q.Take]
	}
	hits := make([]nugetSearchHit, 0, len(page.Data))
	named := map[string][]string{}
	display := map[string]map[string]string{}
	for _, item := range page.Data {
		id, err := nuget.IDKey(item.ID)
		if err != nil || named[id] != nil || len(item.Versions) > s.NativeVersionLimit {
			return nil, 0, errUpstream
		}
		keys := make([]string, 0, len(item.Versions))
		display[id] = map[string]string{}
		for _, v := range item.Versions {
			key, err := nuget.VersionKey(v.Version)
			if err != nil {
				return nil, 0, errUpstream
			}
			keys = append(keys, key)
			display[id][key] = v.Version
		}
		named[id] = keys
		hits = append(hits, nugetSearchHit{idKey: id, values: map[string]string{"id": item.ID, "title": boundedString(item.Title, 512),
			"description": boundedString(item.Description, 16384), "summary": boundedString(item.Summary, 4096),
			"tags": boundedString(nugetTextList(item.Tags, " "), 4096), "authors": boundedString(nugetTextList(item.Authors, ", "), 4096),
			"projecturl": item.ProjectURL, "licenseurl": item.LicenseURL, "iconurl": item.IconURL}})
	}
	visible, err := s.DB.NuGetProxySearchVersions(ctx, i, proxy.Name, named)
	if err != nil {
		return nil, 0, err
	}
	kept := hits[:0]
	for _, hit := range hits {
		for _, key := range visible[hit.idKey] {
			hit.versions = append(hit.versions, display[hit.idKey][key])
		}
		if len(hit.versions) > 0 {
			kept = append(kept, hit)
		}
	}
	return kept, *page.TotalHits, nil
}

// nugetGroupSearch searches each member in order, a hosted one in its
// catalog and a proxy through its remote, for the results up to the
// requested page, and lists each package ID once, in order of first
// appearance. The group's view of the ID decides its owner and versions; the
// owner's own result describes it, and an ID the owner did not return shows
// only its ID. A proxy member without a search resource contributes no
// results. The total is the sum of the members' totals.
func (s *Server) nugetGroupSearch(r *http.Request, i store.Identity, group store.Repository, q store.NuGetSearchRequest) ([]nugetSearchHit, int64, error) {
	ctx := r.Context()
	window := min(q.Skip+q.Take, maxGroupSearchWindow)
	if q.Skip >= window {
		return []nugetSearchHit{}, 0, nil
	}
	sub := q
	sub.Skip, sub.Take = 0, window
	var total int64
	order := []string{}
	found := map[string]map[string]nugetSearchHit{}
	for _, name := range group.Settings.Members {
		member, err := s.DB.Repository(ctx, i, name)
		if err != nil {
			return nil, 0, err
		}
		var hits []nugetSearchHit
		var memberTotal int64
		switch member.Mode {
		case "hosted":
			items, count, err := s.DB.NuGetSearch(ctx, i, member.Name, sub, s.NativeVersionLimit, s.NativeMetadataBytes)
			if err != nil {
				return nil, 0, err
			}
			for _, item := range items {
				hits = append(hits, nugetSearchHit{idKey: item.IDKey, values: item.Catalog.Values})
			}
			memberTotal = count
		case "proxy":
			if member.Settings.NuGetSearch == nil {
				continue
			}
			if hits, memberTotal, err = s.nugetProxySearch(ctx, i, member, sub); err != nil {
				return nil, 0, err
			}
		default:
			return nil, 0, store.ErrConflict
		}
		total += memberTotal
		found[member.Name] = map[string]nugetSearchHit{}
		for _, hit := range hits {
			if !seenNuGetHit(found, hit.idKey) {
				order = append(order, hit.idKey)
			}
			found[member.Name][hit.idKey] = hit
		}
	}
	listed := []nugetSearchHit{}
	for _, id := range order {
		if len(listed) >= window {
			break
		}
		view, _, err := s.nugetGroupView(r, i, group, id, "")
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if len(view.Versions) == 0 {
			continue
		}
		hit, owned := found[view.Source.Name][id]
		if !owned {
			hit = nugetSearchHit{idKey: id, values: map[string]string{"id": id}}
		}
		hit.versions = view.Versions
		listed = append(listed, hit)
	}
	if q.Skip >= len(listed) {
		return []nugetSearchHit{}, total, nil
	}
	return listed[q.Skip:min(len(listed), window)], total, nil
}

func seenNuGetHit(found map[string]map[string]nugetSearchHit, id string) bool {
	for _, hits := range found {
		if _, ok := hits[id]; ok {
			return true
		}
	}
	return false
}

// nugetTextList reads a NuGet text field that is either one string or a
// list of strings, joining a list with separator.
func nugetTextList(raw json.RawMessage, separator string) string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		out := ""
		for n, value := range many {
			if n > 0 {
				out += separator
			}
			out += value
		}
		return out
	}
	return ""
}
