// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/p2"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type p2ProxyContextKey struct{}

// p2Proxy serves a read-only proxy of a simple upstream p2 repository (ADR
// 0149). The upstream's artifacts.jar and content.jar are cached after
// validation; the proxy serves its own p2.index naming only those jar
// indexes; an artifact is admitted only with the SHA-256 the verified
// upstream artifacts.jar lists for it.
func (s *Server) p2Proxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A p2 proxy is read-only; publish to a hosted repository.")
		return
	}
	kind, _, _, ok := p2.Kind(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	if kind == "index" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeContent(w, r, p, time.Time{}, bytes.NewReader([]byte("version=1\nmetadata.repository.factory.order=content.xml,\\!\nartifact.repository.factory.order=artifacts.xml,\\!\n")))
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if kind == "plugin" || kind == "feature" || kind == "binary" {
		index, err := s.resolveProxy(ctx, i, repo, "artifacts.jar", force)
		if err != nil {
			respondErr(w, err)
			return
		}
		raw, err := s.readArtifactBytes(ctx, i, index.artifact, p2.MaxIndexBytes)
		if err != nil {
			respondErr(w, err)
			return
		}
		list, err := p2.ParseArtifacts(raw)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		expected := ""
		for _, a := range list {
			if a.Path == p {
				expected = a.SHA256
			}
		}
		if expected == "" {
			respondErr(w, store.ErrNotFound)
			return
		}
		ctx = context.WithValue(ctx, p2ProxyContextKey{}, expected)
	}
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillP2Proxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchP2Proxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchP2Proxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, _, _, ok := p2.Kind(lease.Path)
	if !ok || kind == "index" {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	artifact := kind == "plugin" || kind == "feature" || kind == "binary"
	expected, _ := ctx.Value(p2ProxyContextKey{}).(string)
	if artifact && expected == "" {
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
	result := store.RetrievalResult{Status: http.StatusOK, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if result.FreshSeconds, _, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit := int64(p2.MaxIndexBytes)
	if artifact {
		limit = p2.MaxArtifactBytes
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
	raw, err := s.readArtifactBytes(ctx, i, store.Artifact{Digest: object.Digest, Size: object.Size}, limit)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	_, id, version, _ := p2.Kind(lease.Path)
	switch kind {
	case "artifacts":
		_, err = p2.ParseArtifacts(raw)
	case "content":
		err = p2.CheckContent(raw)
	default:
		err = p2.InspectArtifact(kind, id, version, raw)
	}
	if err != nil {
		result.Failure = "upstream_metadata_invalid"
		return result
	}
	result.Object, result.MediaType = &object, store.P2Media
	return result
}
