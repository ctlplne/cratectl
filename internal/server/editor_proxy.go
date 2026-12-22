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

	"ctlplne.dev/cratectl/internal/agentplugins"
	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/jetbrains"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
)

type editorProxyContextKey struct{}

type editorDownload struct {
	path, pin, digest string
	plugin            jetbrains.Remote
	extension         vsix.Entry
	agent             *agentplugins.Remote
}

func (s *Server) editorBinding(ctx context.Context, i store.Identity, repo store.Repository, path string, plan store.EditorAdmission) (editorDownload, error) {
	if repo.Format == store.VSIXFormat {
		e, err := s.DB.VSIXProxyBinding(ctx, i, repo, path, plan)
		return editorDownload{path: e.ArchivePath(), digest: e.Digest, extension: e}, err
	}
	if repo.Format == store.AgentPluginsFormat {
		e, err := s.DB.AgentPluginProxyBinding(ctx, i, repo, path, plan)
		return editorDownload{path: e.Relative, pin: e.Digest, digest: e.Digest, agent: &e}, err
	}
	e, err := s.DB.JetBrainsProxyBinding(ctx, i, repo, path, plan)
	d := editorDownload{path: e.Relative, digest: e.Digest, plugin: e}
	if e.QueryPin {
		d.pin = e.Digest
	}
	return d, err
}

func (s *Server) editorProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, path string, force bool) (store.EditorAdmission, string, error) {
	catalog, err := s.resolveProxy(ctx, i, repo, path, force)
	if err != nil {
		return store.EditorAdmission{}, "", err
	}
	return store.EditorAdmission{CatalogPath: path, CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}, catalog.cache, nil
}

func (s *Server) editorProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, path, digest, catalogPath string, force bool) (resolvedArtifact, error) {
	plan, _, err := s.editorProxyCatalog(ctx, i, repo, catalogPath, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	entry, err := s.editorBinding(ctx, i, repo, path, plan)
	if err != nil {
		return resolvedArtifact{}, err
	}
	// Only an agent plugin may be read by path alone: its catalog then
	// names the digest.
	if entry.digest != digest && (digest != "" || entry.agent == nil) {
		return resolvedArtifact{}, store.ErrConflict
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, editorProxyContextKey{}, &plan), i, repo, path, force)
	if err != nil {
		return resolved, err
	}
	resolved.editorProxy = &plan
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	return resolved, nil
}

func (s *Server) fillEditorProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchEditorProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		err := s.DB.CompleteEditorRetrieval(ctx, i, lease, result)
		if ctx.Err() == nil || err == nil {
			return err
		}
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchEditorProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	build, catalog := store.JetBrainsCatalogName(lease.Path)
	if build == "default" {
		build = ""
	}
	failure := "upstream_jetbrains_binding_changed"
	entry := editorDownload{path: "updatePlugins.xml"}
	switch repo.Format {
	case store.VSIXFormat:
		catalog = lease.Path == store.VSIXCatalogPath
		failure = "upstream_vsix_binding_changed"
	case store.AgentPluginsFormat:
		var name string
		name, catalog = store.AgentPluginCatalogName(lease.Path)
		build, failure = "", "upstream_agent_plugin_binding_changed"
		entry.path = "marketplace.json"
		if name != "default" {
			entry.path = name + "-marketplace.json"
		}
	}
	var plan *store.EditorAdmission
	if !catalog {
		plan, _ = ctx.Value(editorProxyContextKey{}).(*store.EditorAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: failure}
		}
		var err error
		entry, err = s.editorBinding(ctx, i, repo, lease.Path, *plan)
		if err != nil {
			return store.RetrievalResult{Failure: failure}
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
	if catalog && repo.Format == store.VSIXFormat {
		return s.fetchVSIXCatalog(ctx, i, repo, lease, endpoint, strings.TrimSuffix(cfg.URL, "/")+"/")
	}
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	response, err := endpoint.GetPluginResource(ctx, entry.path, build, entry.pin, validators)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, EditorProxy: plan}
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
		if catalog && repo.Format == store.AgentPluginsFormat {
			result.Failure = s.stageAgentPluginCatalog(ctx, i, strings.TrimSuffix(cfg.URL, "/")+"/", lease.Path, response.Body, &result)
		} else if catalog {
			result.Failure = s.stageJetBrainsCatalog(ctx, i, strings.TrimSuffix(cfg.URL, "/")+"/", build, response.Body, &result)
		} else {
			result.Failure = s.stageEditorArchive(ctx, i, entry, response, &result)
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

func (s *Server) stageEditorArchive(ctx context.Context, i store.Identity, download editorDownload, response *http.Response, result *store.RetrievalResult) string {
	limit := int64(jetbrains.UploadBytes)
	if download.extension.Digest != "" {
		limit = vsix.UploadBytes
	} else if download.agent != nil {
		limit = agentplugins.UploadBytes
	}
	if response.ContentLength > limit {
		return "upstream_archive_budget"
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), download.digest, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || obj.Size > limit {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, obj.Digest, obj.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	if entry := download.extension; entry.Digest != "" {
		p, _, err := vsix.Inspect(ctx, file, obj.Size, entry.Coordinate)
		if err != nil {
			return "upstream_archive_invalid"
		}
		if !entry.Binds(p) {
			return "upstream_vsix_binding_changed"
		}
		metadata, err := json.Marshal(store.VSIXVersion{Extension: p, Validated: true})
		if err != nil {
			return "upstream_metadata_invalid"
		}
		result.Object, result.MediaType, result.Metadata = &obj, store.VSIXMedia, metadata
		return ""
	}
	if entry := download.agent; entry != nil {
		p, err := agentplugins.Inspect(ctx, file, obj.Size, entry.Coordinate)
		if err != nil {
			return "upstream_archive_invalid"
		}
		if !entry.Binds(p) {
			return "upstream_agent_plugin_binding_changed"
		}
		metadata, err := json.Marshal(store.AgentPluginVersion{Plugin: p, Validated: true})
		if err != nil {
			return "upstream_metadata_invalid"
		}
		result.Object, result.MediaType, result.Metadata = &obj, store.AgentPluginMedia, metadata
		return ""
	}
	entry := download.plugin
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
