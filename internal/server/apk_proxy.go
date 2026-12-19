// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/apk"
	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type apkProxyContextKey struct{}

// apkProxyBinding is what an admitted package must match: the checksum its
// index lists and the upstream path to fetch it from.
type apkProxyBinding struct{ Checksum, Upstream string }

// apkProxy serves a read-only Alpine proxy (ADR 0127). The upstream's
// signed index reaches apk unchanged, so apk verifies the upstream's key; a
// package is admitted only when its control checksum is the one the cached
// index lists for it.
func (s *Server) apkProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An Alpine proxy is read-only; publish to a hosted repository.")
		return
	}
	kind, arch, file, ok := store.APKProxyPath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if kind == "package" {
		// apk asks for noarch packages under noarch/; upstream archives
		// keep them in each architecture's directory.
		arches := []string{arch}
		if arch == "noarch" {
			var err error
			if arches, err = s.DB.APKProxyIndexArches(ctx, i, repo.Name); err != nil {
				respondErr(w, err)
				return
			}
		}
		var binding *apkProxyBinding
		for _, indexArch := range arches {
			index, err := s.resolveProxy(ctx, i, repo, store.APKIndexPath(indexArch), force && arch != "noarch")
			if err != nil {
				respondErr(w, err)
				return
			}
			f, err := s.Blobs.OpenVerified(ctx, i.Tenant, index.artifact.Digest, index.artifact.Size)
			if err != nil {
				respondErr(w, err)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(f, apk.MaxIndexBytes+1))
			f.Close()
			if err != nil {
				respondErr(w, err)
				return
			}
			checksums, err := apk.IndexChecksums(raw)
			if err != nil {
				respondErr(w, store.ErrConflict)
				return
			}
			if expected, listed := checksums[file]; listed {
				binding = &apkProxyBinding{Checksum: expected, Upstream: indexArch + "/" + file}
				break
			}
		}
		if binding == nil {
			respondErr(w, store.ErrNotFound)
			return
		}
		ctx = context.WithValue(ctx, apkProxyContextKey{}, binding)
	}
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillAPKProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchAPKProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchAPKProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, _, file, ok := store.APKProxyPath(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	binding, _ := ctx.Value(apkProxyContextKey{}).(*apkProxyBinding)
	if kind == "package" && binding == nil {
		return store.RetrievalResult{Failure: "upstream_index_binding_changed"}
	}
	target := lease.Path
	if binding != nil {
		target = binding.Upstream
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
	response, err := endpoint.Get(ctx, target, nil)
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
	limit, media := int64(apk.MaxIndexBytes), store.APKUpstreamIndexMedia
	if kind == "package" {
		limit, media = apk.MaxPackageBytes, store.APKMedia
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), "", response.ContentLength)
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
	if kind == "index" {
		raw, err := io.ReadAll(io.LimitReader(stored, apk.MaxIndexBytes+1))
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if _, err := apk.IndexChecksums(raw); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	} else {
		pkg, err := apk.Inspect(stored, object.Size)
		if err != nil || pkg.FileName() != file {
			result.Failure = "upstream_archive_invalid"
			return result
		}
		if pkg.Checksum != binding.Checksum {
			result.Failure = "upstream_integrity_failure"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
