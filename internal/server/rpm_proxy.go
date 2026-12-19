// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/rpm"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type rpmProxyContextKey struct{}

// rpmProxy serves a read-only RPM proxy (ADR 0124). repomd.xml follows the
// cache policy; a data file is admitted only with the SHA-256 the cached
// repomd.xml names for it; a package is admitted only when its header names
// the requested file.
func (s *Server) rpmProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An RPM proxy is read-only; publish to a hosted repository.")
		return
	}
	kind, ok := store.RPMProxyKind(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	var resolved resolvedArtifact
	var err error
	if kind == "data" {
		var expected string
		expected, err = s.rpmProxyDataChecksum(ctx, i, repo, p, force)
		if err == nil {
			resolved, err = s.resolveProxy(context.WithValue(ctx, rpmProxyContextKey{}, expected), i, repo, p, force)
			if err == nil && resolved.artifact.Digest != expected {
				// repomd.xml moved on since this file was cached.
				resolved, err = s.resolveProxy(context.WithValue(ctx, rpmProxyContextKey{}, expected), i, repo, p, true)
				if err == nil && resolved.artifact.Digest != expected {
					err = store.ErrConflict
				}
			}
		}
	} else {
		resolved, err = s.resolveProxy(ctx, i, repo, p, force)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// rpmProxyDataChecksum reads the cached repomd.xml's SHA-256 for a data file.
func (s *Server) rpmProxyDataChecksum(ctx context.Context, i store.Identity, repo store.Repository, p string, force bool) (string, error) {
	repomd, err := s.resolveProxy(ctx, i, repo, "repodata/repomd.xml", force)
	if err != nil {
		return "", err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, repomd.artifact.Digest, repomd.artifact.Size)
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(file, rpm.MaxRepomdBytes+1))
	file.Close()
	if err != nil {
		return "", err
	}
	data, err := rpm.ParseRepomd(raw)
	if err != nil {
		return "", store.ErrConflict
	}
	for _, d := range data {
		if d.Href == p {
			if d.ChecksumType != "sha256" || !validDigest(d.Checksum) {
				return "", store.ErrConflict
			}
			return d.Checksum, nil
		}
	}
	return "", store.ErrNotFound
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) fillRPMProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchRPMProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchRPMProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, ok := store.RPMProxyKind(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	expected, _ := ctx.Value(rpmProxyContextKey{}).(string)
	if kind == "data" && expected == "" {
		return store.RetrievalResult{Failure: "upstream_repodata_binding_changed"}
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
	result := store.RetrievalResult{Status: http.StatusOK, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit, media := int64(rpm.MaxRepomdBytes), store.RPMRepomdMedia
	switch kind {
	case "data":
		limit, media = store.MaxRPMDataBytes, store.RPMDataMedia
	case "package":
		limit, media = rpm.MaxPackageBytes, store.RPMMedia
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), expected, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size > limit {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	stored, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	defer stored.Close()
	switch kind {
	case "repomd":
		raw, err := io.ReadAll(io.LimitReader(stored, rpm.MaxRepomdBytes+1))
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if _, err := rpm.ParseRepomd(raw); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "package":
		pkg, err := rpm.Inspect(stored, object.Size)
		if err != nil || pkg.FileName() != path.Base(lease.Path) {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
