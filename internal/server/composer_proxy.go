// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/composer"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type composerProxyContextKey struct{}

type composerProxyRead struct {
	catalogDigest string
	admissions    []store.NativeAdmission
}

// composerLocator reads a proxy distribution URL's pin: sha256=DIGEST for an
// archive whose upstream pins its SHA-256, or pin=KEY for one pinned at its
// first fetch, KEY being the SHA-256 of its source URL.
func composerLocator(coordinate composer.Coordinate, query string) (key string, firstFetch, ok bool) {
	if key, ok = strings.CutPrefix(query, "sha256="); !ok {
		if key, firstFetch = strings.CutPrefix(query, "pin="); !firstFetch {
			return "", false, false
		}
	}
	parsed, parsedKey, parsedFirstFetch, ok := store.ParseComposerProxyLocator(store.ComposerProxyLocator(coordinate, key, firstFetch))
	return key, firstFetch, ok && parsed == coordinate && parsedKey == key && parsedFirstFetch == firstFetch
}

func (s *Server) serveComposerProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, coordinate composer.Coordinate) {
	digest, firstFetch, ok := composerLocator(coordinate, r.URL.RawQuery)
	if !ok {
		fail(w, 400, "composer_proxy_digest_required", "Use the pinned archive URL advertised in Composer metadata.")
		return
	}
	resolved, err := s.composerProxyArchive(r.Context(), i, repo, coordinate, digest, firstFetch, forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// composerProxyArchive resolves a pinned distribution the proxy's admitted
// catalog binds to an upstream URL: by its SHA-256, or by its source key for a
// first-fetch pin, whose first fill fixes its bytes.
func (s *Server) composerProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, coordinate composer.Coordinate, digest string, firstFetch,
	force bool) (resolvedArtifact, error) {
	path := store.ComposerProxyLocator(coordinate, digest, firstFetch)
	catalog, err := s.resolveProxy(ctx, i, repo, store.ComposerCatalogPath(coordinate.Name, coordinate.Development()), force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	plan := &composerProxyRead{catalogDigest: catalog.artifact.Digest, admissions: catalog.admissions}
	if _, err = s.DB.ComposerProxyBinding(ctx, i, repo, coordinate, digest, firstFetch, plan.catalogDigest,
		s.NativeVersionLimit, s.NativeMetadataBytes, plan.admissions); err != nil {
		return resolvedArtifact{}, err
	}
	authorized := context.WithValue(ctx, composerProxyContextKey{}, plan)
	resolved, err := s.resolveProxy(authorized, i, repo, path, force)
	if err != nil {
		return resolved, err
	}
	resolved.composerProxy = plan
	resolved.admissions = append(resolved.admissions, plan.admissions...)
	return resolved, nil
}

func (s *Server) composerProxyVersions(r *http.Request, i store.Identity, repo store.Repository, base, name string, development bool) ([]composerVersion, error) {
	ctx := r.Context()
	catalog, err := s.resolveProxy(ctx, i, repo, store.ComposerCatalogPath(name, development), forceRefresh(r))
	if err != nil {
		return nil, err
	}
	// Through a reviewed group, only versions allowed in the proxy are listed.
	via, _ := ctx.Value(composerGroupVia{}).(store.Repository)
	versions, err := s.DB.ComposerProxyVersions(ctx, i, repo, catalog.artifact, s.NativeVersionLimit, s.NativeMetadataBytes, catalog.admissions, via.RequireReview)
	if err != nil {
		return nil, err
	}
	rows := make([]composerVersion, 0, len(versions))
	for _, version := range versions {
		coordinate := version.Coordinate()
		_, key, firstFetch := store.ComposerEntryLocator(version)
		query, reference := "?sha256="+key, key
		if firstFetch {
			query = "?pin=" + key
			if version.Reference != "" {
				reference = version.Reference
			}
		}
		rows = append(rows, composerVersion{Package: version.Package, Normalized: coordinate.NormalizedVersion(), Dist: composerDist{
			Type: "zip", URL: s.PublicURL + base + coordinate.Path() + query, Reference: reference, SHA1: version.SHA1, SHA256: version.SHA256,
		}})
	}
	return rows, nil
}

func (s *Server) fillComposerProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	result := s.fetchComposerProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchComposerProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	config := *repo.Settings.Upstream
	name, development, catalog := store.ParseComposerCatalogPath(lease.Path)
	var entry composer.RemoteDistribution
	if !catalog {
		coordinate, digest, firstFetch, ok := store.ParseComposerProxyLocator(lease.Path)
		plan, planned := ctx.Value(composerProxyContextKey{}).(*composerProxyRead)
		if !ok || !planned || plan == nil {
			return store.RetrievalResult{Failure: "upstream_composer_binding_changed"}
		}
		var err error
		entry, err = s.DB.ComposerProxyBinding(ctx, i, repo, coordinate, digest, firstFetch, plan.catalogDigest, s.NativeVersionLimit, s.NativeMetadataBytes,
			plan.admissions)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_composer_binding_changed"}
		}
		config, err = downloadSource(repo, entry.URL)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
	}
	headers := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	var response *http.Response
	if catalog {
		credential, err := s.credential(i.Tenant, config)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_credential_authority"}
		}
		endpoint, err := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
		defer endpoint.Close()
		path := "p2/" + name
		if development {
			path += "~dev"
		}
		response, err = endpoint.Get(ctx, path+".json", headers)
		if err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
	} else {
		// The archive is read through the source admitting its URL, with
		// that source's credential; a redirect (packagist.org's GitHub API
		// archive URLs redirect to codeload) is followed only into the
		// configured sources, each with its own credential.
		var release func()
		var err error
		if response, release, err = s.getDelivery(ctx, i, repo, entry.URL, headers); err != nil {
			return store.RetrievalResult{Failure: cargoTransportFailure(err)}
		}
		defer release()
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
		var err error
		result.FreshSeconds, _, err = cachePolicy(response.Header, repo, lease, response.StatusCode)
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
			result.Failure = s.stageComposerCatalog(ctx, i, repo, name, development, response.Body, &result)
		} else {
			result.Failure = s.stageComposerProxyArchive(ctx, i, entry, response, &result)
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

func (s *Server) stageComposerCatalog(ctx context.Context, i store.Identity, repo store.Repository, name string, development bool,
	body io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(composer.CatalogBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	versions, err := composer.ParseCatalog(ctx, raw, name, development, min(10000, s.NativeVersionLimit), limit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	catalog := store.ComposerProxyCatalog{Name: name, Development: development, Distributions: []composer.RemoteDistribution{}}
	for _, entry := range versions {
		if ctx.Err() != nil {
			return "retrieval_cancelled"
		}
		// Without the upstream's SHA-256 a version is offered only when the
		// proxy pins archives at their first fetch.
		if !entry.ContentPinned() && !repo.Settings.ComposerFirstFetchPins {
			continue
		}
		if _, err := downloadSource(repo, entry.URL); err != nil {
			return "upstream_authority_failure"
		}
		catalog.Distributions = append(catalog.Distributions, entry)
	}
	data, err := json.Marshal(catalog)
	if err != nil || int64(len(data)) > limit {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.ComposerCatalogMedia, data
	return ""
}

func (s *Server) stageComposerProxyArchive(ctx context.Context, i store.Identity, entry composer.RemoteDistribution,
	response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > composer.UploadBytes {
		return "upstream_archive_budget"
	}
	hash := crypt.CompatibilityHash("sha1")
	reader := io.TeeReader(io.LimitReader(response.Body, composer.UploadBytes+1), hash)
	object, err := s.Blobs.Put(ctx, i.Tenant, reader, entry.SHA256, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > composer.UploadBytes {
		return "upstream_transfer_failure"
	}
	sha1 := hex.EncodeToString(hash.Sum(nil))
	if entry.SHA1 != "" && entry.SHA1 != sha1 {
		return "upstream_integrity_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	meta, err := composer.Inspect(ctx, file, object.Size, entry.Coordinate())
	if err != nil {
		return "upstream_archive_invalid"
	}
	if !entry.Package.SameInstallation(meta) {
		return "upstream_composer_binding_changed"
	}
	stored := store.ComposerPackage{Package: meta, SHA1: sha1, Validated: true}
	if !entry.ContentPinned() {
		// A first-fetch pin records its source; these bytes become the pin.
		stored.SourceURL = entry.URL
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.ComposerMedia, data
	return ""
}
