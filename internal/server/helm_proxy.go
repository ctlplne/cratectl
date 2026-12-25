// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/helmchart"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type helmProxyContextKey struct{}

// helmProxy serves a read-only Helm HTTP proxy: index.yaml is rebuilt from
// the admitted upstream index and every archive is a digest-pinned locator.
func (s *Server) helmProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Helm proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	if request == helmchart.IndexFile {
		entries, err := s.helmProxyEntries(ctx, i, repo, force, false)
		s.writeHelmIndex(w, r, repo.Name, entries, err)
		return
	}
	resolved, err := s.helmProxyArchive(ctx, i, repo, request, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// helmProxyEntries lists the versions a proxy's admitted index offers under
// current policy; with review, only those allowed, as a reviewed group needs.
func (s *Server) helmProxyEntries(ctx context.Context, i store.Identity, repo store.Repository, force, review bool) ([]store.HelmIndexEntry, error) {
	catalog, err := s.resolveProxy(ctx, i, repo, store.HelmProxyCatalogPath, force)
	if err != nil {
		return nil, err
	}
	return s.DB.HelmProxyIndex(ctx, i, repo, catalog.artifact.Digest, s.NativeVersionLimit, catalog.admissions, review)
}

// helmProxyArchive resolves a pinned chart locator the proxy's admitted index
// binds to an upstream URL and digest. The locator with .prov appended
// resolves the upstream provenance file at the archive URL with .prov
// appended, bound to the same digest and served only while the archive is.
func (s *Server) helmProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, request string, force bool) (resolvedArtifact, error) {
	archive, provenance := strings.CutSuffix(request, helmchart.ProvenanceSuffix)
	if _, _, valid := helmchart.ParsePinnedPath(archive); !valid {
		return resolvedArtifact{}, store.ErrNotFound
	}
	if provenance {
		if _, err := s.helmProxyArchive(ctx, i, repo, archive, force); err != nil {
			return resolvedArtifact{}, err
		}
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.HelmProxyCatalogPath, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	plan := &store.HelmProxyAdmission{CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}
	if _, err := s.DB.HelmProxyBinding(ctx, i, repo, request, plan.CatalogDigest, plan.Generations); err != nil {
		return resolvedArtifact{}, err
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, helmProxyContextKey{}, plan), i, repo, request, force)
	if err != nil {
		return resolved, err
	}
	resolved.helmProxy = plan
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	return resolved, nil
}

func (s *Server) fillHelmProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchHelmProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchHelmProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	catalog := lease.Path == store.HelmProxyCatalogPath
	provenance := strings.HasSuffix(lease.Path, helmchart.ProvenanceSuffix)
	var entry store.HelmProxyEntry
	var plan *store.HelmProxyAdmission
	if !catalog {
		plan, _ = ctx.Value(helmProxyContextKey{}).(*store.HelmProxyAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: "upstream_helm_binding_changed"}
		}
		var err error
		entry, err = s.DB.HelmProxyBinding(ctx, i, repo, lease.Path, plan.CatalogDigest, plan.Generations)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_helm_binding_changed"}
		}
	}
	config := *repo.Settings.Upstream
	credential, err := s.credential(i.Tenant, config)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	var response *http.Response
	if catalog {
		response, err = endpoint.Get(ctx, helmchart.IndexFile, validators)
	} else {
		// The binding admitted this URL inside the configured source or a
		// download source. The shared delivery path checks it again and
		// follows a redirect only into those sources, each with its own
		// credential, so a changed source cannot redirect a credential.
		// Helm reads a provenance file at the archive URL with .prov appended.
		target := entry.URL
		if provenance {
			target += helmchart.ProvenanceSuffix
		}
		var release func()
		if response, release, err = s.getDelivery(ctx, i, repo, target, validators); err == nil {
			defer release()
		}
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, HelmProxy: plan}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
		result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, response.StatusCode)
		if err != nil {
			result.Failure = "upstream_cache_policy_failure"
			return result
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
			result.Failure = s.stageHelmProxyCatalog(ctx, i, repo, config.URL, response.Body, &result)
		} else if provenance {
			result.Failure = s.stageHelmProxyProvenance(ctx, i, lease.Path, entry, response, &result)
		} else {
			result.Failure = s.stageHelmProxyArchive(ctx, i, lease.Path, entry, response, &result)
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

// stageHelmProxyCatalog keeps each version whose first archive URL resolves
// inside the configured source or a configured download source. Other
// versions are never advertised.
func (s *Server) stageHelmProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, source string, input io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(helmchart.MaxIndexBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	entries, _, err := helmchart.ParseIndex(ctx, raw, s.NativeVersionLimit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	// Helm resolves relative archive URLs against the repository URL.
	base, err := url.Parse(source)
	if err != nil {
		return "upstream_authority_failure"
	}
	if !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
	}
	catalog := make(map[string]store.HelmProxyEntry, len(entries))
	for _, remote := range entries {
		link, err := url.Parse(remote.URLs[0])
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(link)
		resolved.RawQuery, resolved.ForceQuery = "", false
		if _, err := downloadSource(repo, resolved.String()); link.RawQuery != "" || link.Fragment != "" || err != nil {
			continue
		}
		coordinate := helmchart.Coordinate{Name: remote.Chart.Name, Version: remote.Chart.Version}
		entry := store.HelmProxyEntry{Chart: remote.Chart, Digest: remote.Digest, URL: resolved.String(), Created: remote.Created}
		if entry.Valid(coordinate.Path()) {
			catalog[coordinate.Path()] = entry
		}
	}
	metadata, err := json.Marshal(catalog, json.Deterministic(true))
	if err != nil || int64(len(metadata)) > 16<<20 {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.HelmProxyCatalogMedia, metadata
	return ""
}

// stageHelmProxyProvenance keeps an upstream provenance file only when its
// clear-signed message names the coordinate and the digest the admitted index
// advertised for the archive. The signature is the consuming client's to
// verify.
func (s *Server) stageHelmProxyProvenance(ctx context.Context, i store.Identity, path string, entry store.HelmProxyEntry, response *http.Response, result *store.RetrievalResult) string {
	coordinate, digest, ok := helmchart.ParsePinnedProvenancePath(path)
	if !ok || digest != entry.Digest {
		return "upstream_helm_binding_changed"
	}
	if response.ContentLength > helmchart.MaxProvenanceBytes {
		return "upstream_provenance_budget"
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, helmchart.MaxProvenanceBytes+1))
	if err != nil {
		return "upstream_transfer_failure"
	}
	if len(data) > helmchart.MaxProvenanceBytes {
		return "upstream_provenance_budget"
	}
	signed, err := helmchart.ParseProvenance(data, coordinate)
	if err != nil {
		return "upstream_provenance_invalid"
	}
	if signed.Digest != entry.Digest {
		return "upstream_helm_binding_changed"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	encoded, err := json.Marshal(store.HelmProvenance{ChartDigest: entry.Digest, Validated: true}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.HelmProvenanceMedia, encoded
	return ""
}

func (s *Server) stageHelmProxyArchive(ctx context.Context, i store.Identity, path string, entry store.HelmProxyEntry, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > helmchart.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	coordinate, digest, ok := helmchart.ParsePinnedPath(path)
	if !ok || digest != entry.Digest {
		return "upstream_helm_binding_changed"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, helmchart.MaxArchiveBytes+1), entry.Digest, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > helmchart.MaxArchiveBytes {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	chart, err := helmchart.Inspect(ctx, file, object.Size, coordinate)
	if err != nil {
		return "upstream_archive_invalid"
	}
	if !entry.Binds(chart) {
		return "upstream_helm_binding_changed"
	}
	encoded, err := json.Marshal(store.HelmChart{Chart: chart, Validated: true}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.HelmMedia, encoded
	return ""
}
