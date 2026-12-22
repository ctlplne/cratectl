// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/mlrepo"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type mlProxyContextKey struct{}

// mlProxyManifest reads one version's manifest from the remote repository's
// folder, REPO/models/NAME/VERSION/model-manifest.json, or its cache.
func (s *Server) mlProxyManifest(ctx context.Context, i store.Identity, repo store.Repository, e mlrepo.Entity, force bool) (resolvedArtifact, mlrepo.Manifest, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, e.ManifestPath(), force)
	if err != nil {
		return resolved, mlrepo.Manifest{}, err
	}
	m, err := store.ValidateMLManifest(resolved.artifact)
	return resolved, m, err
}

// mlProxyFile resolves one file under its version's current manifest, which
// names the only digest the remote may answer with.
func (s *Server) mlProxyFile(ctx context.Context, i store.Identity, target mlSelection, force bool) (resolvedArtifact, error) {
	manifest, m, err := s.mlProxyManifest(ctx, i, target.repo, target.entity, force)
	if err != nil || target.slot == "" {
		return manifest, err
	}
	f, ok := m.Find(target.slot, target.file)
	if !ok {
		return resolvedArtifact{}, store.ErrNotFound
	}
	ctx = context.WithValue(ctx, mlProxyContextKey{}, f)
	path := target.entity.FilePath(target.slot, target.file)
	resolved, err := s.resolveProxy(ctx, i, target.repo, path, force)
	if err == nil && resolved.artifact.Digest != f.Checksums.SHA256 && !force {
		// The cached copy is an earlier manifest's.
		resolved, err = s.resolveProxy(ctx, i, target.repo, path, true)
	}
	if err == nil && resolved.artifact.Digest != f.Checksums.SHA256 {
		err = store.ErrConflict
	}
	return resolved, err
}

func (s *Server) fillMLProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, proxyFillLimit)
	defer cancel()
	result := s.fetchMLProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchMLProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	e, rest, ok := mlrepo.ParseEntity(lease.Path)
	if repo.Settings.Upstream == nil || !ok {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	manifest := !strings.Contains(rest, "/")
	expected, bound := ctx.Value(mlProxyContextKey{}).(mlrepo.File)
	if !manifest && !bound {
		return store.RetrievalResult{Failure: "upstream_index_binding_changed"}
	}
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	response, err := endpoint.Get(ctx, lease.Path, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	if manifest {
		raw, err := io.ReadAll(io.LimitReader(response.Body, mlrepo.MaxManifestBytes+1))
		if err != nil || len(raw) > mlrepo.MaxManifestBytes {
			result.Failure = "upstream_metadata_budget"
			return result
		}
		m, err := mlrepo.Parse(raw, e, nil)
		var data []byte
		if err == nil {
			data, err = mlrepo.Encode(m)
		}
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
		if err != nil {
			result.Failure = "upstream_transfer_failure"
			return result
		}
		result.Object, result.MediaType, result.Metadata = &object, store.MLManifestMedia, data
		return result
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, expected.Size+1), expected.Checksums.SHA256, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size != expected.Size {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	result.Object, result.MediaType = &object, store.MLObjectMedia
	return result
}
