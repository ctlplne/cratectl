// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/p2"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type p2ProxyContextKey struct{}

// p2Proxy serves a read-only proxy of an upstream p2 repository (ADR 0149).
// Each location, the root or a composite child below it, takes its shape
// from the upstream p2.index: simple with jar or xz indexes, or composite.
// Indexes are cached after validation and the proxy serves its own
// p2.index; a composite is served with only the children it can proxy; an
// artifact is admitted only with the SHA-256 its location's verified
// artifact index lists for it.
func (s *Server) p2Proxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A p2 proxy is read-only; publish to a hosted repository.")
		return
	}
	location, kind, _, _, ok := p2.ProxyKind(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	// An artifact is bound by indexes already cached when they list it:
	// released p2 repositories never change an artifact's bytes, and
	// upstreams such as download.eclipse.org send no usable freshness, so
	// revalidating both indexes for every download would stall clients.
	artifact := kind == "plugin" || kind == "feature" || kind == "binary"
	layout, err := s.p2ProxyLayout(ctx, i, repo, location, force, artifact)
	if err != nil {
		respondErr(w, err)
		return
	}
	switch kind {
	case "index":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeContent(w, r, p, time.Time{}, strings.NewReader(p2.Index(layout.Shape)))
		return
	case "composite-artifacts", "composite-content":
		if layout.Shape != p2.ShapeComposite {
			respondErr(w, store.ErrNotFound)
			return
		}
		body, err := s.p2ProxyComposite(ctx, i, repo, location, p, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Type", store.P2Media)
		http.ServeContent(w, r, p, time.Time{}, bytes.NewReader(body))
		return
	case "artifacts":
		// The artifact index is always served governed, as a jar.
		if layout.Shape == p2.ShapeComposite {
			respondErr(w, store.ErrNotFound)
			return
		}
		body, err := s.p2ProxyArtifacts(ctx, i, repo, location, layout, force, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Type", store.P2Media)
		http.ServeContent(w, r, p, time.Time{}, bytes.NewReader(body))
		return
	case "artifacts-xz":
		respondErr(w, store.ErrNotFound)
		return
	case "content":
		if layout.Shape != p2.ShapeJar {
			respondErr(w, store.ErrNotFound)
			return
		}
	case "content-xz":
		if layout.Shape != p2.ShapeXZ {
			respondErr(w, store.ErrNotFound)
			return
		}
	default:
		if layout.Shape == p2.ShapeComposite {
			respondErr(w, store.ErrNotFound)
			return
		}
		expected, err := s.p2ProxyListed(ctx, i, repo, location, layout, p, force)
		if err != nil {
			respondErr(w, err)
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

// p2ProxyLayout reads a location's verified upstream p2.index. A location
// without one is simple with jar indexes, as p2 itself assumes.
func (s *Server) p2ProxyLayout(ctx context.Context, i store.Identity, repo store.Repository, location string, force, cached bool) (p2.Layout, error) {
	raw, err := s.p2ProxyIndexBytes(ctx, i, repo, p2.Join(location, "p2.index"), p2.MaxIndexFileBytes, force, cached)
	if errors.Is(err, store.ErrNotFound) {
		return p2.Layout{Shape: p2.ShapeJar}, nil
	}
	if err != nil {
		return p2.Layout{}, err
	}
	layout, err := p2.ParseIndex(raw)
	if err != nil {
		return p2.Layout{}, store.ErrConflict
	}
	return layout, nil
}

// p2ProxyIndexBytes reads a verified upstream index through the proxy. With
// cached, a copy already cached is used without revalidating it.
func (s *Server) p2ProxyIndexBytes(ctx context.Context, i store.Identity, repo store.Repository, p string, limit int64, force, cached bool) ([]byte, error) {
	if cached && !force {
		if artifact, err := s.DB.Artifact(ctx, i, repo.Name, p); err == nil {
			return s.readArtifactBytes(ctx, i, artifact, limit)
		}
	}
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		return nil, err
	}
	return s.readArtifactBytes(ctx, i, resolved.artifact, limit)
}

// p2ProxyArtifactsXML reads a simple location's verified upstream artifact
// index.
func (s *Server) p2ProxyArtifactsXML(ctx context.Context, i store.Identity, repo store.Repository, location string, layout p2.Layout, force, cached bool) ([]byte, error) {
	raw, err := s.p2ProxyIndexBytes(ctx, i, repo, p2.Join(location, layout.ArtifactsFile()), p2.MaxIndexBytes, force, cached)
	if err != nil {
		return nil, err
	}
	kind := "artifacts"
	if layout.ArtifactsXZ {
		kind = "artifacts-xz"
	}
	data, err := p2.ArtifactsXML(kind, raw)
	if err != nil {
		return nil, store.ErrConflict
	}
	return data, nil
}

// p2ProxyArtifacts serves a location's artifact index governed: without the
// mirror and statistics properties that would let clients download around
// cratectl.
func (s *Server) p2ProxyArtifacts(ctx context.Context, i store.Identity, repo store.Repository, location string, layout p2.Layout, force, cached bool) ([]byte, error) {
	data, err := s.p2ProxyArtifactsXML(ctx, i, repo, location, layout, force, cached)
	if err != nil {
		return nil, err
	}
	body, err := p2.GovernedArtifacts(data)
	if err != nil {
		return nil, store.ErrConflict
	}
	return body, nil
}

// p2ProxyComposite serves a verified upstream composite index with only the
// children that resolve inside the repository, so each is read through the
// proxy under the same policy.
func (s *Server) p2ProxyComposite(ctx context.Context, i store.Identity, repo store.Repository, location, p string, force bool) ([]byte, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		return nil, err
	}
	raw, err := s.readArtifactBytes(ctx, i, resolved.artifact, p2.MaxCompositeBytes)
	if err != nil {
		return nil, err
	}
	file := path.Base(p)
	name, children, err := p2.ParseComposite(file, raw)
	if err != nil {
		return nil, store.ErrConflict
	}
	kept := []string{}
	for _, child := range children {
		if _, relative, ok := p2.Child(location, child); ok {
			kept = append(kept, relative)
		}
	}
	return p2.Composite(file, name, kept)
}

// p2ProxyListed returns the SHA-256 a location's verified artifact index
// lists for the artifact at p.
// A cached index that does not list the artifact is read again under the
// cache policy, in case the upstream has published it since.
func (s *Server) p2ProxyListed(ctx context.Context, i store.Identity, repo store.Repository, location string, layout p2.Layout, p string, force bool) (string, error) {
	relative := p
	if location != "" {
		relative = strings.TrimPrefix(p, location+"/")
	}
	for _, cached := range []bool{true, false} {
		data, err := s.p2ProxyArtifactsXML(ctx, i, repo, location, layout, force, cached)
		if err != nil {
			return "", err
		}
		list, err := p2.ParseArtifactsXML(data)
		if err != nil {
			return "", store.ErrConflict
		}
		for _, a := range list {
			if a.Path == relative {
				return a.SHA256, nil
			}
		}
		if force {
			break
		}
	}
	return "", store.ErrNotFound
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
	_, kind, id, version, ok := p2.ProxyKind(lease.Path)
	if !ok {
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
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit := p2.ProxyLimit(kind)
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
	switch kind {
	case "index":
		_, err = p2.ParseIndex(raw)
	case "artifacts":
		_, err = p2.ParseArtifacts(raw)
	case "content":
		err = p2.CheckContent(raw)
	case "artifacts-xz":
		_, err = p2.ParseArtifactsXZ(raw)
	case "content-xz":
		err = p2.CheckContentXZ(raw)
	case "composite-artifacts", "composite-content":
		_, _, err = p2.ParseComposite(path.Base(lease.Path), raw)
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
