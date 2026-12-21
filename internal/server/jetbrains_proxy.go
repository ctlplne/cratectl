// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type jetBrainsProxyContextKey struct{}

func (s *Server) jetBrainsProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, build string, force bool) (store.JetBrainsAdmission, string, error) {
	path := store.JetBrainsCatalogPath(build)
	catalog, err := s.resolveProxy(ctx, i, repo, path, force)
	if err != nil {
		return store.JetBrainsAdmission{}, "", err
	}
	return store.JetBrainsAdmission{CatalogPath: path, CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}, catalog.cache, nil
}

func (s *Server) jetBrainsProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, path, digest, build string, force bool) (resolvedArtifact, error) {
	plan, _, err := s.jetBrainsProxyCatalog(ctx, i, repo, build, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	entry, err := s.DB.JetBrainsProxyBinding(ctx, i, repo, path, plan)
	if err != nil {
		return resolvedArtifact{}, err
	}
	if entry.Digest != digest {
		return resolvedArtifact{}, store.ErrConflict
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, jetBrainsProxyContextKey{}, &plan), i, repo, path, force)
	if err != nil {
		return resolved, err
	}
	resolved.jetBrainsProxy = &plan
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	return resolved, nil
}

func (s *Server) fillJetBrainsProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchJetBrainsProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchJetBrainsProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	build, catalog := store.JetBrainsCatalogName(lease.Path)
	if build == "default" {
		build = ""
	}
	path, pin := "updatePlugins.xml", ""
	var entry jetbrains.Remote
	var plan *store.JetBrainsAdmission
	if !catalog {
		plan, _ = ctx.Value(jetBrainsProxyContextKey{}).(*store.JetBrainsAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: "upstream_jetbrains_binding_changed"}
		}
		var err error
		entry, err = s.DB.JetBrainsProxyBinding(ctx, i, repo, lease.Path, *plan)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_jetbrains_binding_changed"}
		}
		path = entry.Relative
		if entry.QueryPin {
			pin = entry.Digest
		}
	}
	cfg := *repo.Settings.Upstream
	credential, err := s.credential(i.Tenant, cfg)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(cfg, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	response, err := endpoint.GetPluginResource(ctx, path, build, pin, validators)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, JetBrainsProxy: plan}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
		result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, response.StatusCode)
		if err != nil {
			result.Failure = "upstream_cache_policy_failure"
			return result
		}
		// A stale feed must never authorize new transfers, even for a
		// previously issued digest URL. Cached files need a current catalog.
		if catalog {
			result.StaleSeconds = 0
		}
		if !cargoIdentityEncoding(response) {
			result.Failure = "unexpected_upstream_encoding"
			return result
		}
		result.ETag, result.Modified = response.Header.Get("ETag"), response.Header.Get("Last-Modified")
		if len(result.ETag) > 1024 || len(result.Modified) > 128 {
			result.Failure = "upstream_header_limit"
			return result
		}
		if response.StatusCode == http.StatusNotModified {
			return result
		}
		if catalog {
			result.Failure = s.stageJetBrainsCatalog(ctx, i, strings.TrimSuffix(cfg.URL, "/")+"/", build, response.Body, &result)
		} else {
			result.Failure = s.stageJetBrainsArchive(ctx, i, entry, response, &result)
		}
	case http.StatusNotFound:
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, response.StatusCode)
	default:
		result.Failure = "upstream_rejected_request"
		if response.StatusCode >= 500 {
			result.Failure = "transient_upstream_failure"
		}
	}
	return result
}

func (s *Server) stageJetBrainsCatalog(ctx context.Context, i store.Identity, base, build string, body io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(jetbrains.MaxCatalogBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	entries, err := jetbrains.ParseCatalog(ctx, raw, base, s.NativeVersionLimit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	numeric, _ := jetbrains.Build(build)
	for _, entry := range entries {
		if !entry.Supports(numeric) {
			return "upstream_metadata_invalid"
		}
	}
	// Deterministic JSON makes equivalent feeds share the same object.
	metadata, err := json.Marshal(entries)
	if err != nil || int64(len(metadata)) > limit {
		return "upstream_metadata_budget"
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &obj, store.JetBrainsCatalogMedia, metadata
	return ""
}

func (s *Server) stageJetBrainsArchive(ctx context.Context, i store.Identity, entry jetbrains.Remote, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > jetbrains.UploadBytes {
		return "upstream_archive_budget"
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, jetbrains.UploadBytes+1), entry.Digest, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || obj.Size > jetbrains.UploadBytes {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, obj.Digest, obj.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	p, err := jetbrains.Inspect(ctx, file, obj.Size, entry.Coordinate)
	if err != nil {
		return "upstream_archive_invalid"
	}
	if !entry.Binds(p) {
		return "upstream_jetbrains_binding_changed"
	}
	metadata, err := json.Marshal(store.JetBrainsVersion{Plugin: p, Validated: true})
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &obj, store.JetBrainsMedia(entry.Coordinate), metadata
	return ""
}
