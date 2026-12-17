// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/luarock"
	"ctlplne.dev/cratectl/internal/store"
)

// luaRocksProxyListLimit bounds the withdrawn and cached files one proxy
// manifest consults.
const luaRocksProxyListLimit = 50000

// luaRocksProxyRocks lists the remote's rock versions, each with the arches
// listed for it, under current policy (ADR 0106). A version is withdrawn
// while its rockspec or source rock is denied or deleted, failed to fill
// within the retry window, or never verified; a binary rock is left out on
// the same terms for itself. Under review, and while the remote is down and
// the catalog is served stale, only files cached and consumable are listed,
// so a client never picks a file the proxy cannot serve.
func (s *Server) luaRocksProxyRocks(ctx context.Context, i store.Identity, repo store.Repository, force bool) (map[string]map[string][]string, error) {
	catalog, err := s.resolveProxy(ctx, i, repo, store.LuaRocksProxyCatalogPath, force)
	if err != nil {
		return nil, err
	}
	listed, err := store.DecodeLuaRocksProxyCatalog(catalog.artifact, store.LuaRocksProxyCatalogVersions)
	if err != nil {
		return nil, err
	}
	withdrawn, err := s.DB.LuaRocksProxyWithdrawn(ctx, i, repo.Name, luaRocksProxyListLimit)
	if err != nil {
		return nil, err
	}
	// Through a reviewed group, only versions allowed in the proxy are listed.
	via, _ := ctx.Value(luaRocksGroupVia{}).(store.Repository)
	var allowed map[[2]string]map[string]bool
	if repo.RequireReview || via.RequireReview || catalog.cache == "stale" {
		entries, err := s.DB.LuaRocksReviewed(ctx, i, repo.Name, via.RequireReview, luaRocksProxyListLimit)
		if err != nil {
			return nil, err
		}
		allowed = luaRocksArches(entries)
	}
	visible := map[string]map[string][]string{}
	for name, versions := range listed.Rocks {
		for _, version := range versions {
			key := [2]string{name, version}
			if withdrawn.Withdrawn(luarock.FileName(name, version, luarock.ArchRockspec)) ||
				withdrawn.Withdrawn(luarock.FileName(name, version, luarock.ArchSource)) ||
				allowed != nil && (!allowed[key][luarock.ArchRockspec] || !allowed[key][luarock.ArchSource]) {
				continue
			}
			arches := []string{luarock.ArchRockspec, luarock.ArchSource}
			for _, arch := range listed.Binaries[name][version] {
				if !withdrawn.Withdrawn(luarock.FileName(name, version, arch)) && (allowed == nil || allowed[key][arch]) {
					arches = append(arches, arch)
				}
			}
			if visible[name] == nil {
				visible[name] = map[string][]string{}
			}
			visible[name][version] = arches
		}
	}
	return visible, nil
}

// luaRocksProxyFile fills one file of a version the catalog offers, then reads
// it through the shared resolution path as a hosted file is read. A source or
// binary rock needs the rockspec of its version first, because it must carry
// exactly those bytes.
func (s *Server) luaRocksProxyFile(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (resolvedArtifact, error) {
	name, version, arch, ok := luarock.ParseFileName(p)
	if !ok {
		return resolvedArtifact{}, store.ErrNotFound
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.LuaRocksProxyCatalogPath, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	listed, err := store.DecodeLuaRocksProxyCatalog(catalog.artifact, store.LuaRocksProxyCatalogVersions)
	if err != nil {
		return resolvedArtifact{}, err
	}
	withdrawn, err := s.DB.LuaRocksProxyWithdrawn(ctx, i, repo.Name, luaRocksProxyListLimit)
	if err != nil {
		return resolvedArtifact{}, err
	}
	if !slices.Contains(listed.Rocks[name], version) || !slices.Contains(listed.Arches(name, version), arch) || withdrawn.Policy[p] {
		// A denied or deleted cached file answers as a hosted one does.
		if _, err := s.DB.Artifact(ctx, i, repo.Name, p); errors.Is(err, store.ErrDenied) {
			return resolvedArtifact{}, err
		}
		return resolvedArtifact{}, store.ErrNotFound
	}
	if arch != luarock.ArchRockspec {
		// Filling the rockspec is what matters here; its own decision governs
		// its own reads, as a hosted rockspec's does, so an unreviewed or
		// denied rockspec does not stop the rock from filling.
		if _, err := s.resolveProxy(ctx, i, repo, luarock.FileName(name, version, luarock.ArchRockspec), force); err != nil && !errors.Is(err, store.ErrDenied) {
			return resolvedArtifact{}, err
		}
	}
	return s.resolveProxy(ctx, i, repo, p, force)
}

func (s *Server) fillLuaRocksProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	result := s.fetchLuaRocksProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// luaRocksRemote is one fill's view of the remote LuaRocks server. It reuses
// the registry request, cache-policy and negative-answer rules of a Swift
// remote, which are not Swift-specific.
type luaRocksRemote struct{ swiftRemote }

func (s *Server) fetchLuaRocksProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	var name, version, arch string
	if lease.Path != store.LuaRocksProxyCatalogPath {
		var ok bool
		if name, version, arch, ok = luarock.ParseFileName(lease.Path); !ok {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		// A cached file is verified bytes and never changes: a refresh keeps
		// it without asking the remote, so a remote that later serves other
		// bytes for the version can neither replace nor withdraw it.
		if cached, err := s.DB.LuaRocksProxyCached(ctx, i, repo.Name, lease.Path); err == nil {
			return store.RetrievalResult{Status: http.StatusOK, Object: &blob.Object{Digest: cached.Digest, Size: cached.Size}, MediaType: cached.MediaType,
				Metadata: cached.Metadata, FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
		} else if !errors.Is(err, store.ErrNotFound) {
			return store.RetrievalResult{Failure: "upstream_luarocks_binding_changed"}
		}
	}
	remote, failure := s.swiftRemote(i, repo)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer remote.endpoint.Close()
	t := luaRocksRemote{remote}
	switch {
	case lease.Path == store.LuaRocksProxyCatalogPath:
		return t.manifest(ctx, lease)
	case arch == luarock.ArchRockspec:
		return t.rockspec(ctx, lease, name, version)
	default:
		return t.rock(ctx, lease, name, version, arch)
	}
}

// manifest reads the remote's Lua manifest without executing it and keeps
// the versions that offer both a rockspec and a source rock, with the binary
// rocks they offer.
func (t luaRocksRemote) manifest(ctx context.Context, lease store.Retrieval) store.RetrievalResult {
	response, failure := t.get(ctx, "manifest", "*/*")
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, luarock.MaxManifestBytes+1))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	if len(body) > luarock.MaxManifestBytes {
		return store.RetrievalResult{Failure: "upstream_metadata_budget"}
	}
	rocks, binaries, err := luarock.ParseManifestBinaries(body, store.LuaRocksProxyCatalogVersions)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	for _, versions := range rocks {
		slices.Sort(versions)
	}
	metadata, err := json.Marshal(store.LuaRocksProxyCatalog{Rocks: rocks, Binaries: binaries}, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.LuaRocksProxyCatalogMedia, metadata
	return result
}

// rockspec fills one rockspec as an upload is accepted: its literal package
// and version must name the requested file.
func (t luaRocksRemote) rockspec(ctx context.Context, lease store.Retrieval, name, version string) store.RetrievalResult {
	response, failure := t.get(ctx, lease.Path, "*/*")
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, luarock.MaxRockspecBytes+1))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	spec, err := luarock.ParseRockspec(body)
	if err != nil || spec.Package != name || spec.Version != version {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, bytes.NewReader(body), "", int64(len(body)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	metadata, err := json.Marshal(store.LuaRock{Package: name, Version: version, Arch: luarock.ArchRockspec, Validated: true})
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.LuaRockspecMedia, metadata
	return result
}

// rock fills one source or binary rock as an upload is accepted: it must be
// a bounded zip that carries, at its root, exactly the rockspec the proxy
// holds for its version.
func (t luaRocksRemote) rock(ctx context.Context, lease store.Retrieval, name, version, arch string) store.RetrievalResult {
	rockspec, err := t.s.DB.LuaRocksProxyCached(ctx, t.i, t.repo.Name, luarock.FileName(name, version, luarock.ArchRockspec))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_luarocks_rockspec_unavailable"}
	}
	spec, err := t.s.readSmallArtifact(ctx, t.i.Tenant, rockspec, luarock.MaxRockspecBytes)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_luarocks_rockspec_unavailable"}
	}
	response, failure := t.get(ctx, lease.Path, "*/*")
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	if response.ContentLength > luarock.MaxRockBytes {
		return store.RetrievalResult{Failure: "upstream_archive_budget"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, io.LimitReader(response.Body, luarock.MaxRockBytes+1), "", response.ContentLength)
	if err != nil || object.Size > luarock.MaxRockBytes {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	file, err := t.s.Blobs.OpenVerified(ctx, t.i.Tenant, object.Digest, object.Size)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	err = luarock.InspectSourceRock(file, object.Size, name, version, spec)
	file.Close()
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_archive_invalid"}
	}
	metadata, err := json.Marshal(store.LuaRock{Package: name, Version: version, Arch: arch, Validated: true, Rockspec: rockspec.Digest})
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.LuaSourceRockMedia, metadata
	return result
}
