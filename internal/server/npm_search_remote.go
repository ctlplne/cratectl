// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

// npmGroupSearchWindow bounds how many results, skipped ones included, a
// group assembles from its members.
const npmGroupSearchWindow = 100

type npmRemoteHit struct {
	pkg    store.NPMSearchPackage
	remote bool
}

// npmSearchPackages answers a search. A proxy that passes searches on, and a
// group with such a member, also find packages that nobody has fetched yet
// (ADR 0247).
func (s *Server) npmSearchPackages(ctx context.Context, i store.Identity, repo store.Repository, text string, from, size int) ([]store.NPMSearchPackage, int, error) {
	local := func(name string, from, size int) ([]store.NPMSearchPackage, int, error) {
		return s.DB.NPMSearch(ctx, i, name, text, from, size, min(s.NativeVersionLimit, 10000), s.NativeTagLimit, s.NativeMetadataBytes)
	}
	switch {
	case repo.Mode == "proxy" && repo.Settings.NPMSearch && size > 0:
		hits, total, err := s.npmRemoteSearch(ctx, i, repo, text, from, size)
		if err != nil {
			return nil, 0, err
		}
		out, err := s.npmSearchVisible(ctx, i, repo, hits)
		return out, total, err
	case repo.Mode == "group" && size > 0:
		members, err := s.searchMembers(ctx, i, repo)
		if err != nil {
			return nil, 0, err
		}
		if !slices.ContainsFunc(members, func(m store.Repository) bool { return m.Settings.NPMSearch }) {
			break
		}
		window := min(from+size, npmGroupSearchWindow)
		hits, seen, total := []npmRemoteHit{}, map[string]bool{}, 0
		for _, member := range members {
			var found []npmRemoteHit
			var count int
			if member.Settings.NPMSearch {
				var err error
				if found, count, err = s.npmRemoteSearch(ctx, i, member, text, 0, window); err != nil {
					return nil, 0, err
				}
			} else {
				packages, n, err := local(member.Name, 0, window)
				if err != nil {
					return nil, 0, err
				}
				count = n
				for _, pkg := range packages {
					found = append(found, npmRemoteHit{pkg: pkg})
				}
			}
			total += count
			for _, hit := range found {
				if !seen[hit.pkg.Name] {
					seen[hit.pkg.Name] = true
					hits = append(hits, hit)
				}
			}
		}
		out, err := s.npmSearchVisible(ctx, i, repo, hits)
		if err != nil {
			return nil, 0, err
		}
		return out[min(from, len(out)):min(from+size, len(out))], total, nil
	}
	return local(repo.Name, from, size)
}

// searchMembers lists the members of a group whose upstreams a search may ask.
// It is empty if the caller may not read one of them or one is unavailable: the
// group then serves nothing through it, so nothing is asked, and the group's
// own state answers as it does without upstream search.
func (s *Server) searchMembers(ctx context.Context, i store.Identity, group store.Repository) ([]store.Repository, error) {
	members := make([]store.Repository, 0, len(group.Settings.Members))
	for _, name := range group.Settings.Members {
		member, err := s.DB.Repository(ctx, i, name)
		if store.SearchSourceUnavailable(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, nil
}

// npmSearchVisible keeps the hits that the endpoint would serve. What it has a
// current catalog of is described from there and not from the search result.
func (s *Server) npmSearchVisible(ctx context.Context, i store.Identity, repo store.Repository, hits []npmRemoteHit) ([]store.NPMSearchPackage, error) {
	out := make([]store.NPMSearchPackage, 0, len(hits))
	for batch := range slices.Chunk(hits, 250) {
		versions := make(map[string]string, len(batch))
		for _, hit := range batch {
			versions[hit.pkg.Name] = hit.pkg.Version
		}
		answers, err := s.DB.NPMSearchAnswers(ctx, i, repo.Name, versions, min(s.NativeVersionLimit, 10000), s.NativeTagLimit, s.NativeMetadataBytes)
		if err != nil {
			return nil, err
		}
		for _, hit := range batch {
			if answer := answers[hit.pkg.Name]; answer.Package != nil {
				out = append(out, *answer.Package)
			} else if answer.Open && hit.remote {
				out = append(out, hit.pkg)
			}
		}
	}
	return out, nil
}

// npmRemoteSearch passes one search on to a proxy's source. Results that no
// npm client could ask cratectl for are left out.
func (s *Server) npmRemoteSearch(ctx context.Context, i store.Identity, proxy store.Repository, text string, from, size int) ([]npmRemoteHit, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if proxy.Settings.Upstream == nil {
		return nil, 0, store.ErrConflict
	}
	config := *proxy.Settings.Upstream
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return nil, 0, errUpstream
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return nil, 0, errUpstream
	}
	defer endpoint.Close()
	response, err := endpoint.GetNPMSearch(ctx, text, size, from)
	if err != nil {
		return nil, 0, errUpstream
	}
	raw, err := readNuGetDocument(response, min(s.NativeMetadataBytes, 16<<20))
	if err != nil {
		return nil, 0, errUpstream
	}
	return parseNPMRemoteSearch(raw, size)
}

func parseNPMRemoteSearch(raw []byte, size int) ([]npmRemoteHit, int, error) {
	var page struct {
		Objects []struct {
			Package struct {
				Name        string          `json:"name"`
				Version     string          `json:"version"`
				Description json.RawMessage `json:"description"`
				Date        json.RawMessage `json:"date"`
			} `json:"package"`
		} `json:"objects"`
		Total *int `json:"total"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Objects == nil || page.Total == nil || *page.Total < 0 {
		return nil, 0, errUpstream
	}
	hits, seen := []npmRemoteHit{}, map[string]bool{}
	for _, object := range page.Objects[:min(size, len(page.Objects))] {
		p := object.Package
		version, err := semver.StrictNewVersion(p.Version)
		if len(p.Name) > 214 || !npmName.MatchString(p.Name) || err != nil || len(p.Version) > 128 || version.String() != p.Version || seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		hit := npmRemoteHit{remote: true, pkg: store.NPMSearchPackage{Name: p.Name, Version: p.Version, Maintainers: []struct{}{}}}
		var description string
		var date time.Time
		if json.Unmarshal(p.Description, &description) == nil {
			hit.pkg.Description = store.SearchDescription(strings.ToValidUTF8(description, ""))
		}
		if json.Unmarshal(p.Date, &date) == nil {
			hit.pkg.Date = date.UTC()
		}
		hits = append(hits, hit)
	}
	return hits, *page.Total, nil
}
