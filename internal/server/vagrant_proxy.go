// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vagrant"
)

type vagrantProxyContextKey struct{}

// vagrantProxy serves a read-only Vagrant proxy (ADR 0129). An upstream
// catalog is cached under the cache policy and served with each
// SHA-256-checksummed provider pointing at the proxy; a box is admitted only
// with the SHA-256 the cached catalog names for it.
func (s *Server) vagrantProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Vagrant proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	org, box, catalog := vagrant.ParseCatalogPath(p)
	c, isBox := vagrant.ParsePath(p)
	if !catalog && !isBox {
		respondErr(w, store.ErrNotFound)
		return
	}
	if isBox {
		org, box = c.Org, c.Box
	}
	cached, err := s.resolveProxy(ctx, i, repo, org+"/"+box, force && catalog)
	if err != nil {
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, cached.artifact.Digest, cached.artifact.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, vagrant.MaxCatalogBytes+1))
	file.Close()
	if err != nil {
		respondErr(w, err)
		return
	}
	offered, err := vagrant.ParseUpstreamCatalog(raw, org, box)
	if err != nil {
		respondErr(w, store.ErrConflict)
		return
	}
	if catalog {
		files := make([]vagrant.File, 0, len(offered))
		for _, b := range offered {
			files = append(files, vagrant.File{Coordinate: b.Coordinate, SHA256: b.SHA256})
		}
		if len(files) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(vagrant.BuildCatalog(org, box, s.url("/vagrant/"+repo.Name+"/"), files))
		return
	}
	var source *vagrant.UpstreamBox
	for n := range offered {
		if offered[n].Path() == p {
			source = &offered[n]
			break
		}
	}
	if source == nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, vagrantProxyContextKey{}, source), i, repo, p, false)
	if err == nil && resolved.artifact.Digest != source.SHA256 {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillVagrantProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Hour)
	defer cancel()
	result := s.fetchVagrantProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchVagrantProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	org, box, catalog := vagrant.ParseCatalogPath(lease.Path)
	c, isBox := vagrant.ParsePath(lease.Path)
	if !catalog && !isBox {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	config := *repo.Settings.Upstream
	source, _ := ctx.Value(vagrantProxyContextKey{}).(*vagrant.UpstreamBox)
	if isBox {
		if source == nil || source.Path() != c.Path() {
			return store.RetrievalResult{Failure: "upstream_catalog_binding_changed"}
		}
		var err error
		if config, err = downloadSource(repo, source.URL); err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
	}
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	var response *http.Response
	if catalog {
		response, err = endpoint.Get(ctx, org+"/"+box, http.Header{"Accept": {"application/json"}})
	} else {
		response, err = endpoint.GetURL(ctx, source.URL, nil)
	}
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
	limit, media, expected := int64(vagrant.MaxCatalogBytes), store.VagrantCatalogMedia, ""
	if isBox {
		limit, media, expected = vagrant.MaxBoxBytes, store.VagrantMedia, source.SHA256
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
	if catalog {
		raw, err := io.ReadAll(io.LimitReader(stored, vagrant.MaxCatalogBytes+1))
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if _, err := vagrant.ParseUpstreamCatalog(raw, org, box); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	} else if vagrant.Inspect(stored, object.Size, c.Provider) != nil {
		result.Failure = "upstream_archive_invalid"
		return result
	}
	result.Object, result.MediaType = &object, media
	return result
}
