// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/ngc"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

const ngcUpstreamPage = 1000

type ngcProxyContextKey struct{}

// ngcProxyManifest reads one version's upstream listing, or its cache.
func (s *Server) ngcProxyManifest(ctx context.Context, i store.Identity, repo store.Repository, model ngc.Model, force bool) (resolvedArtifact, ngc.Manifest, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, model.ManifestPath(), force)
	if err != nil {
		return resolved, ngc.Manifest{}, err
	}
	m, err := store.ValidateNGCManifest(resolved.artifact, true)
	return resolved, m, err
}

// ngcProxyFile resolves one file under its version's current listing. Where
// the listing gives a digest, only those bytes are served.
func (s *Server) ngcProxyFile(ctx context.Context, i store.Identity, target ngcSelection, force bool) (resolvedArtifact, error) {
	_, m, err := s.ngcProxyManifest(ctx, i, target.repo, target.model, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	f, ok := m.Find(target.file)
	if !ok {
		return resolvedArtifact{}, store.ErrNotFound
	}
	ctx = context.WithValue(ctx, ngcProxyContextKey{}, f)
	path := target.model.FilePath(target.file)
	resolved, err := s.resolveProxy(ctx, i, target.repo, path, force)
	if err == nil && f.SHA256 != "" && resolved.artifact.Digest != f.SHA256 && !force {
		// The cached copy is an earlier listing's.
		resolved, err = s.resolveProxy(ctx, i, target.repo, path, true)
	}
	if err == nil && f.SHA256 != "" && resolved.artifact.Digest != f.SHA256 {
		err = store.ErrConflict
	}
	return resolved, err
}

func (s *Server) fillNGCProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, proxyFillLimit)
	defer cancel()
	result := s.fetchNGCProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchNGCProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	model, file, ok := ngc.ParseVersionPath(lease.Path)
	if repo.Settings.Upstream == nil || !ok {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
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
	// Without a credential, only NGC's public models can be listed.
	listing := model.ListingPath(repo.Settings.Upstream.CredentialRef == "")
	if file == "" {
		return s.fetchNGCListing(ctx, i, repo, lease, endpoint, listing, model)
	}
	expected, bound := ctx.Value(ngcProxyContextKey{}).(ngc.File)
	if !bound || expected.Path != file {
		return store.RetrievalResult{Failure: "upstream_index_binding_changed"}
	}
	return s.fetchNGCFile(ctx, i, repo, lease, endpoint, listing, expected)
}

// ngcPage reads one page of an upstream listing. The page's signed URLs are
// used at once and never stored.
func ngcPage(ctx context.Context, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint, listing string, query url.Values) (ngc.Listing, []ngc.File, store.RetrievalResult) {
	refuse := func(failure string) (ngc.Listing, []ngc.File, store.RetrievalResult) {
		return ngc.Listing{}, nil, store.RetrievalResult{Failure: failure}
	}
	response, err := endpoint.GetQuery(ctx, listing, query)
	if err != nil {
		return refuse(cargoTransportFailure(err))
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ngc.Listing{}, nil, puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return refuse("upstream_cache_policy_failure")
	}
	if !cargoIdentityEncoding(response) {
		return refuse("unexpected_upstream_encoding")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, ngc.MaxPageBytes+1))
	if err != nil || len(raw) > ngc.MaxPageBytes {
		return refuse("upstream_metadata_budget")
	}
	l, files, err := ngc.ParseListing(raw)
	if err != nil {
		return refuse("upstream_metadata_invalid")
	}
	return l, files, result
}

func (s *Server) fetchNGCListing(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint, listing string, model ngc.Model) store.RetrievalResult {
	m := ngc.Manifest{Model: model, Remote: true}
	var result store.RetrievalResult
	for page := 0; ; page++ {
		l, files, answer := ngcPage(ctx, repo, lease, endpoint, listing, url.Values{"page-size": {strconv.Itoa(ngcUpstreamPage)}, "page-number": {strconv.Itoa(page)}})
		if answer.Failure != "" || answer.Status != http.StatusOK {
			if page > 0 && answer.Failure == "" {
				answer = store.RetrievalResult{Failure: "upstream_metadata_invalid"}
			}
			return answer
		}
		if page == 0 || answer.FreshSeconds < result.FreshSeconds {
			result = answer
		}
		m.Files = append(m.Files, files...)
		if len(m.Files) >= l.Pagination.TotalResults {
			break
		}
		// A short page would silently drop files of the model.
		if len(files) == 0 || len(m.Files) > ngc.MaxFiles {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
	}
	data, err := ngc.Encode(m)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.NGCManifestMedia, data
	return result
}

// fetchNGCFile asks for a new signed URL for one file and fetches it from
// the upstream or a configured download source.
func (s *Server) fetchNGCFile(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint, listing string, expected ngc.File) store.RetrievalResult {
	l, files, result := ngcPage(ctx, repo, lease, endpoint, listing, url.Values{"path": {expected.Path}})
	if result.Failure != "" || result.Status != http.StatusOK {
		return result
	}
	if len(files) != 1 || files[0] != (ngc.File{Path: expected.Path, SHA256: expected.SHA256}) {
		return store.RetrievalResult{Failure: "upstream_index_binding_changed"}
	}
	response, release, err := s.getDelivery(ctx, i, repo, l.URLs[0], nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer release()
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	if !cargoIdentityEncoding(response) {
		return store.RetrievalResult{Failure: "unexpected_upstream_encoding"}
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, response.Body, expected.SHA256, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	if expected.SHA256 != "" {
		// The digest fixes the bytes, so the copy outlives the listing.
		result.FreshSeconds, result.StaleSeconds = repo.Settings.Cache.FreshSeconds, repo.Settings.Cache.StaleSeconds
	}
	result.Object, result.MediaType = &object, store.NGCObjectMedia
	return result
}
