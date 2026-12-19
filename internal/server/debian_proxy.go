// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/debian"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type aptProxyContextKey struct{}

// aptProxy serves a read-only APT proxy (ADR 0126). InRelease follows the
// cache policy and reaches apt unchanged, so apt verifies the archive's own
// signature; an index is admitted only with the SHA-256 the cached InRelease
// names for it; a package only when its control file names the requested
// file.
func (s *Server) aptProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An APT proxy is read-only; publish to a hosted repository.")
		return
	}
	kind, release, relative, ok := store.DebianProxyPath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if kind != "index" {
		resolved, err := s.resolveProxy(ctx, i, repo, p, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	expected, err := s.aptProxyIndexDigest(ctx, i, repo, release, relative, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	bound := context.WithValue(ctx, aptProxyContextKey{}, expected)
	resolved, err := s.resolveProxy(bound, i, repo, p, force)
	if err == nil && resolved.artifact.Digest != expected {
		// The InRelease moved on since this index was cached.
		resolved, err = s.resolveProxy(bound, i, repo, p, true)
		if err == nil && resolved.artifact.Digest != expected {
			err = store.ErrConflict
		}
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// aptProxyIndexDigest reads the SHA-256 the cached InRelease names for an
// index, or the digest a by-hash path names when the InRelease lists it.
func (s *Server) aptProxyIndexDigest(ctx context.Context, i store.Identity, repo store.Repository, release, relative string, force bool) (string, error) {
	cached, err := s.resolveProxy(ctx, i, repo, release, force)
	if err != nil {
		return "", err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, cached.artifact.Digest, cached.artifact.Size)
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(file, debian.MaxUpstreamReleaseBytes+1))
	file.Close()
	if err != nil {
		return "", err
	}
	digests, err := debian.UpstreamDigests(raw)
	if err != nil {
		return "", store.ErrConflict
	}
	if entry, ok := digests[relative]; ok {
		return entry.SHA256, nil
	}
	if dir, digest, ok := strings.Cut(relative, "by-hash/SHA256/"); ok && validDigest(digest) {
		for name, entry := range digests {
			if entry.SHA256 == digest && strings.HasPrefix(name, dir) && !strings.Contains(name[len(dir):], "/") {
				return digest, nil
			}
		}
	}
	return "", store.ErrNotFound
}

func (s *Server) fillAPTProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchAPTProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchAPTProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, _, _, ok := store.DebianProxyPath(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	expected, _ := ctx.Value(aptProxyContextKey{}).(string)
	if kind == "index" && expected == "" {
		return store.RetrievalResult{Failure: "upstream_release_binding_changed"}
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
	limit, media := int64(debian.MaxUpstreamReleaseBytes), store.DebianUpstreamReleaseMedia
	switch kind {
	case "index":
		limit, media = store.MaxDebianIndexBytes, store.DebianIndexMedia
	case "package":
		limit, media = debian.MaxArchiveBytes, store.DebianMedia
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
	case "release":
		raw, err := io.ReadAll(io.LimitReader(stored, debian.MaxUpstreamReleaseBytes+1))
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if _, err := debian.UpstreamDigests(raw); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "package":
		control, err := debian.Inspect(ctx, stored, object.Size)
		if err != nil || (path.Base(lease.Path) != control.PoolFileName() && lease.Path != control.PoolPath()) {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
