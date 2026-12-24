// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/cargo"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// cargoSearchCrates answers a search. A proxy with a search address, and a
// group with such a member, also find crates that nobody has fetched yet
// (ADR 0248).
func (s *Server) cargoSearchCrates(ctx context.Context, i store.Identity, repo store.Repository, query string, limit int) ([]store.CargoSearchHit, int, error) {
	if !cargo.ValidSearch(query, limit) {
		return nil, 0, cargo.ErrInput
	}
	members := []store.Repository{repo}
	if repo.Mode == "group" {
		var err error
		if members, err = s.searchMembers(ctx, i, repo); err != nil {
			return nil, 0, err
		}
	}
	if !slices.ContainsFunc(members, func(m store.Repository) bool { return m.Settings.CargoSearch != nil }) {
		return s.DB.CargoSearch(ctx, i, repo.Name, query, limit)
	}
	named, seen, total := []store.CargoSearchName{}, map[string]bool{}, 0
	for _, member := range members {
		proxy := ""
		var hits []store.CargoSearchHit
		var count int
		var err error
		if member.Settings.CargoSearch != nil {
			proxy = member.Name
			hits, count, err = s.cargoRemoteSearch(ctx, i, member, query, limit)
		} else {
			hits, count, err = s.DB.CargoSearch(ctx, i, member.Name, query, limit)
		}
		if err != nil {
			return nil, 0, err
		}
		total += count
		for _, hit := range hits {
			if key := strings.ToLower(hit.Name); !seen[key] {
				seen[key] = true
				named = append(named, store.CargoSearchName{CargoSearchHit: hit, Proxy: proxy})
			}
		}
	}
	out, err := s.DB.CargoSearchVisible(ctx, i, repo.Name, named, min(s.NativeVersionLimit, 10000), s.NativeMetadataBytes)
	if err != nil {
		return nil, 0, err
	}
	return out[:min(limit, len(out))], total, nil
}

// cargoRemoteSearch passes one search on to a proxy's search address.
func (s *Server) cargoRemoteSearch(ctx context.Context, i store.Identity, proxy store.Repository, query string, limit int) ([]store.CargoSearchHit, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	config := *proxy.Settings.CargoSearch
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return nil, 0, errUpstream
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return nil, 0, errUpstream
	}
	defer endpoint.Close()
	response, err := endpoint.GetCargoSearch(ctx, query, limit)
	if err != nil {
		return nil, 0, errUpstream
	}
	raw, err := readNuGetDocument(response, min(s.NativeMetadataBytes, 16<<20))
	if err != nil {
		return nil, 0, errUpstream
	}
	return parseCargoRemoteSearch(raw, limit)
}

// parseCargoRemoteSearch leaves out results that Cargo could not ask cratectl
// for, and crates of which every version is yanked.
func parseCargoRemoteSearch(raw []byte, limit int) ([]store.CargoSearchHit, int, error) {
	var page struct {
		Crates []struct {
			Name        string          `json:"name"`
			Version     string          `json:"max_version"`
			Description json.RawMessage `json:"description"`
			Yanked      json.RawMessage `json:"yanked"`
		} `json:"crates"`
		Meta struct {
			Total *int `json:"total"`
		} `json:"meta"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Crates == nil || page.Meta.Total == nil || *page.Meta.Total < 0 {
		return nil, 0, errUpstream
	}
	hits, seen := []store.CargoSearchHit{}, map[string]bool{}
	for _, crate := range page.Crates[:min(limit, len(page.Crates))] {
		key, err := cargo.NameKey(crate.Name)
		if err != nil || seen[key] || string(crate.Yanked) == "true" {
			continue
		}
		if _, err := cargo.VersionKey(crate.Version); err != nil {
			continue
		}
		seen[key] = true
		var description string
		_ = json.Unmarshal(crate.Description, &description)
		hits = append(hits, store.CargoSearchHit{Name: crate.Name, Version: crate.Version,
			Description: store.SearchDescription(strings.ToValidUTF8(description, ""))})
	}
	return hits, *page.Meta.Total, nil
}
