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
	"unicode/utf8"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/podspec"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type podProxyContextKey struct{}

// podProxySource is an admitted podspec's HTTP source.
type podProxySource struct{ URL, SHA256 string }

// cocoapodsProxy serves a read-only CocoaPods CDN proxy (ADR 0121). Indexes
// and podspecs come from the upstream CDN source and are cached; a podspec
// whose source is an HTTP archive is served pointing at the proxy's cached
// copy of that archive.
func (s *Server) cocoapodsProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A CocoaPods proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if p == "CocoaPods-version.yml" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, podspec.VersionFile)
		return
	}
	if cached, ok := store.PodProxyIndexPath(p); ok {
		resolved, err := s.resolveProxy(ctx, i, repo, cached, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	var c podspec.Coordinate
	parts := strings.Split(p, "/")
	archive := false
	switch {
	case len(parts) == 7 && parts[0] == "Specs" && parts[6] == parts[4]+".podspec.json":
		c = podspec.Coordinate{Name: parts[4], Version: parts[5]}
		if !podspec.ValidName(c.Name) || !podspec.ValidVersion(c.Version) || strings.Join(parts[1:4], "/") != strings.Join(podspec.Shard(c.Name), "/") {
			respondErr(w, store.ErrNotFound)
			return
		}
	default:
		parsed, kind, ok := podspec.ParsePath(p)
		if !ok || kind != "archive" {
			respondErr(w, store.ErrNotFound)
			return
		}
		c, archive = parsed, true
	}
	specResolved, err := s.resolveProxy(ctx, i, repo, store.PodProxySpecPath(c), force)
	if err != nil {
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, specResolved.artifact.Digest, specResolved.artifact.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, podspec.MaxSpecBytes+1))
	file.Close()
	if err != nil {
		respondErr(w, err)
		return
	}
	spec, err := podspec.CheckSpec(raw, c)
	if err != nil {
		respondErr(w, store.ErrConflict)
		return
	}
	source, _ := spec["source"].(map[string]any)
	httpURL, _ := source["http"].(string)
	declared, _ := source["sha256"].(string)
	if httpURL == "" {
		// A git or other source is not cached: CocoaPods fetches it itself.
		if archive {
			respondErr(w, store.ErrNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
		return
	}
	if _, err := downloadSource(repo, httpURL); err != nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, podProxyContextKey{}, &podProxySource{URL: httpURL, SHA256: declared}), i, repo, c.ArchivePath(), force)
	if err == nil && declared != "" && resolved.artifact.Digest != declared {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if archive {
		resolved.admissions = append(resolved.admissions, specResolved.admissions...)
		s.serveResolvedArtifact(w, r, i, resolved)
		return
	}
	served, err := podspec.Serve(raw, c, s.url("/cocoapods/"+repo.Name+"/"+c.ArchivePath()), resolved.artifact.Digest)
	if err != nil {
		respondErr(w, store.ErrConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(served)
}

func (s *Server) fillCocoaPodsProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchCocoaPodsProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchCocoaPodsProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	c, file, kind, ok := store.ParsePodProxyPath(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	config := *repo.Settings.Upstream
	source, _ := ctx.Value(podProxyContextKey{}).(*podProxySource)
	if kind == "archive" {
		if source == nil {
			return store.RetrievalResult{Failure: "upstream_pod_binding_changed"}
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
	switch kind {
	case "index":
		response, err = endpoint.Get(ctx, file, nil)
	case "spec":
		response, err = endpoint.Get(ctx, "Specs/"+strings.Join(podspec.Shard(c.Name), "/")+"/"+c.Name+"/"+c.Version+"/"+c.Name+".podspec.json", nil)
	default:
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
	if result.FreshSeconds, _, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit, media, expected := int64(store.MaxPodIndexBytes), store.PodIndexMedia, ""
	switch kind {
	case "spec":
		limit, media = podspec.MaxSpecBytes, store.PodSpecMedia
	case "archive":
		limit, media, expected = podspec.MaxArchiveBytes, store.PodArchiveMedia, source.SHA256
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
	case "spec":
		raw, err := io.ReadAll(io.LimitReader(stored, podspec.MaxSpecBytes+1))
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if _, err := podspec.CheckSpec(raw, c); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "archive":
		if podspec.InspectArchive(ctx, stored) != nil {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	case "index":
		raw, err := io.ReadAll(io.LimitReader(stored, store.MaxPodIndexBytes+1))
		if err != nil || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
