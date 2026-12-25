// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

type pubProxyContextKey struct{}

// pubProxy serves a read-only Pub proxy (ADR 0093): each package listing is
// rebuilt from the admitted upstream listing and every archive URL is a
// digest-pinned locator in this repository.
func (s *Server) pubProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Pub proxy is read-only; publish to a hosted repository.")
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	if name, ok := strings.CutPrefix(p, "api/packages/"); ok && !strings.Contains(name, "/") {
		if !pubpkg.ValidName(name) {
			respondErr(w, store.ErrNotFound)
			return
		}
		catalog, err := s.resolveProxy(ctx, i, repo, store.PubProxyCatalogPath(name), force)
		if err != nil {
			respondErr(w, err)
			return
		}
		listed, err := s.DB.PubProxyVersions(ctx, i, repo, name, catalog.artifact.Digest, s.NativeVersionLimit, catalog.admissions)
		if err == nil && len(listed) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.writePubProxyListing(w, r, base, name, listed)
		return
	}
	name, _, _, ok := pubpkg.ParsePinnedPath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.PubProxyCatalogPath(name), force)
	if err != nil {
		respondErr(w, err)
		return
	}
	plan := &store.PubProxyAdmission{CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}
	if _, err := s.DB.PubProxyBinding(ctx, i, repo, p, plan.CatalogDigest, plan.Generations); err != nil {
		respondErr(w, err)
		return
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, pubProxyContextKey{}, plan), i, repo, p, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved.pubProxy = plan
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// writePubProxyListing answers in the hosted repository's shape: versions
// oldest first and the newest stable version (or newest prerelease if none
// is stable) as latest. Retraction is passed through.
func (s *Server) writePubProxyListing(w http.ResponseWriter, r *http.Request, base, name string, listed []store.PubProxyListed) {
	slices.SortFunc(listed, func(a, b store.PubProxyListed) int {
		left, _ := semver.StrictNewVersion(a.Version)
		right, _ := semver.StrictNewVersion(b.Version)
		return left.Compare(right)
	})
	versions := make([]map[string]any, 0, len(listed))
	latest := -1
	for n, entry := range listed {
		version := map[string]any{"version": entry.Version, "archive_url": s.url(base + "/" + entry.Path),
			"archive_sha256": entry.Entry.Digest, "pubspec": entry.Entry.Pubspec}
		if entry.Entry.Published != "" {
			version["published"] = entry.Entry.Published
		}
		if entry.Entry.Retracted {
			version["retracted"] = true
		}
		versions = append(versions, version)
		v, _ := semver.StrictNewVersion(entry.Version)
		if latest < 0 || v.Prerelease() == "" {
			latest = n
		} else if current, _ := semver.StrictNewVersion(listed[latest].Version); current.Prerelease() != "" {
			latest = n
		}
	}
	s.writePubJSON(w, r, http.StatusOK, map[string]any{"name": name, "latest": versions[latest], "versions": versions})
}

func (s *Server) fillPubProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchPubProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchPubProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	name, catalog := strings.CutPrefix(lease.Path, store.PubFormat+"-catalog/")
	config := *repo.Settings.Upstream
	var entry store.PubProxyEntry
	var plan *store.PubProxyAdmission
	if !catalog {
		plan, _ = ctx.Value(pubProxyContextKey{}).(*store.PubProxyAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: "upstream_pub_binding_changed"}
		}
		var err error
		entry, err = s.DB.PubProxyBinding(ctx, i, repo, lease.Path, plan.CatalogDigest, plan.Generations)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_pub_binding_changed"}
		}
		// The catalog admitted this URL inside the source or a configured
		// download source; that source's own credential is sent.
		if config, err = downloadSource(repo, entry.URL); err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
	} else if !pubpkg.ValidName(name) {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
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
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	var response *http.Response
	if catalog {
		validators.Set("Accept", pubMedia)
		response, err = endpoint.Get(ctx, "api/packages/"+name, validators)
	} else {
		// An archive may redirect to a signed URL on its storage: each hop is
		// followed only into the source or a configured download source.
		var release func()
		if response, release, err = s.getDelivery(ctx, i, repo, entry.URL, validators); err == nil {
			defer release()
		}
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, PubProxy: plan}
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
			result.Failure = s.stagePubProxyCatalog(ctx, i, repo, name, response.Body, &result)
		} else {
			result.Failure = s.stagePubProxyArchive(ctx, i, entry, response, &result)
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

// stagePubProxyCatalog keeps each version whose archive URL lies inside the
// configured source or a configured download source. Other versions are
// never advertised, so no credential is sent elsewhere.
func (s *Server) stagePubProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, name string, input io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(pubpkg.MaxListingBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	versions, err := pubpkg.ParseListing(raw, name, s.NativeVersionLimit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	catalog := make(map[string]store.PubProxyEntry, len(versions))
	for _, v := range versions {
		if _, err := downloadSource(repo, v.ArchiveURL); err != nil {
			continue
		}
		entry := store.PubProxyEntry{Pubspec: v.Pubspec, Digest: v.SHA256, URL: v.ArchiveURL, Published: v.Published, Retracted: v.Retracted}
		if entry.Valid(name, v.Version) {
			catalog[v.Version] = entry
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
	result.Object, result.MediaType, result.Metadata = &object, store.PubProxyCatalogMedia, metadata
	return ""
}

// stagePubProxyArchive stores the archive under the advertised digest and
// inspects it with the hosted rules. Different bytes fail the fill.
func (s *Server) stagePubProxyArchive(ctx context.Context, i store.Identity, entry store.PubProxyEntry, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > pubpkg.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, pubpkg.MaxArchiveBytes+1), entry.Digest, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > pubpkg.MaxArchiveBytes {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	spec, err := pubpkg.Inspect(ctx, file, object.Size)
	if err != nil {
		return "upstream_archive_invalid"
	}
	encoded, err := json.Marshal(store.PubVersion{Name: spec.Name, Version: spec.Version, Pubspec: spec.Document, Validated: true}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.PubArchiveMedia, encoded
	return ""
}
