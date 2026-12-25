// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type condaProxyContextKey struct{}

// Authenticated micromamba reconstructs archive URLs from its configured
// channel root. This native channel carries both platform catalogs and the
// source revision in that root, so reconstructed URLs retain the same fence.
func (s *Server) serveCondaProxySnapshot(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) bool {
	if request == "snapshot.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the current Conda proxy channel with GET or HEAD.")
			return true
		}
		subdir := r.URL.Query().Get("subdir")
		if !conda.ValidSubdir(subdir) || subdir == "noarch" {
			respondErr(w, store.ErrNotFound)
			return true
		}
		native, err := s.resolveProxy(r.Context(), i, repo, store.CondaProxyCatalogPath(subdir), forceRefresh(r))
		if err != nil {
			respondErr(w, err)
			return true
		}
		noarch, err := s.resolveProxy(r.Context(), i, repo, store.CondaProxyCatalogPath("noarch"), forceRefresh(r))
		if err != nil {
			respondErr(w, err)
			return true
		}
		channel := s.PublicURL + "/conda/" + repo.Name + "/snapshots/channel/" + strconv.FormatInt(repo.SourceRevision, 10) + "/" +
			"platform-" + subdir + "/" + native.artifact.Digest + "/" + noarch.artifact.Digest + "/"
		w.Header().Set("Cache-Control", "private, no-cache")
		writeJSON(w, 200, map[string]string{"channel": channel, "native_sha256": native.artifact.Digest,
			"noarch_sha256": noarch.artifact.Digest})
		return true
	}
	rest, matched := strings.CutPrefix(request, "snapshots/channel/")
	if !matched {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read a pinned Conda proxy channel with GET or HEAD.")
		return true
	}
	parts := strings.SplitN(rest, "/", 5)
	if len(parts) != 5 {
		respondErr(w, store.ErrNotFound)
		return true
	}
	platform, labeled := strings.CutPrefix(parts[1], "platform-")
	if parts[0] != strconv.FormatInt(repo.SourceRevision, 10) || !labeled || !conda.ValidSubdir(platform) || platform == "noarch" ||
		len(parts[2]) != 64 || len(parts[3]) != 64 {
		respondErr(w, store.ErrNotFound)
		return true
	}
	requestedSubdir, name, found := strings.Cut(parts[4], "/")
	if !found || (requestedSubdir != platform && requestedSubdir != "noarch") {
		respondErr(w, store.ErrNotFound)
		return true
	}
	var catalog resolvedArtifact
	expected := parts[2]
	channel := &store.CondaProxyChannel{Platform: platform, NativeDigest: parts[2], NoarchDigest: parts[3],
		SourceRevision: repo.SourceRevision}
	for _, scope := range []struct{ subdir, digest string }{{platform, parts[2]}, {"noarch", parts[3]}} {
		current, err := s.resolveProxy(r.Context(), i, repo, store.CondaProxyCatalogPath(scope.subdir), false)
		if err != nil {
			respondErr(w, err)
			return true
		}
		if current.artifact.Digest != scope.digest {
			respondErr(w, store.ErrCondaSnapshotChanged)
			return true
		}
		if scope.subdir == requestedSubdir {
			catalog, expected = current, scope.digest
		}
		if scope.subdir == platform {
			channel.NativeGenerations = current.admissions
		} else {
			channel.NoarchGenerations = current.admissions
		}
	}
	if condaIndexName(name) {
		channelURL := s.PublicURL + "/conda/" + repo.Name + "/snapshots/channel/" + strings.Join(parts[:4], "/") + "/"
		index, err := s.DB.CondaProxyIndex(r.Context(), i, repo, requestedSubdir,
			channelURL+requestedSubdir+"/", expected, s.NativeVersionLimit, s.NativeMetadataBytes, catalog.admissions, channel)
		serveCondaIndex(w, r, name, index, err)
		return true
	}
	pinned, ok := store.CondaProxyPinnedPath(expected, requestedSubdir+"/"+name)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return true
	}
	s.serveCondaProxyPackage(w, r, i, repo, pinned, channel)
	return true
}

func (s *Server) condaProxyIndex(r *http.Request, i store.Identity, repo store.Repository, subdir string) (string, error) {
	path := store.CondaProxyCatalogPath(subdir)
	catalog, err := s.resolveProxy(r.Context(), i, repo, path, forceRefresh(r))
	if err != nil {
		return "", err
	}
	return s.DB.CondaProxyIndex(r.Context(), i, repo, subdir,
		s.PublicURL+"/conda/"+repo.Name+"/snapshots/"+catalog.artifact.Digest+"/"+subdir+"/", catalog.artifact.Digest,
		s.NativeVersionLimit, s.NativeMetadataBytes, catalog.admissions, nil)
}

func (s *Server) serveCondaProxyPackage(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string,
	channel ...*store.CondaProxyChannel) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read Conda proxy archives with GET or HEAD.")
		return
	}
	catalogDigest, coordinate, ok := store.ParseCondaProxyPinnedPath(path)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	catalog, err := s.resolveProxy(ctx, i, repo, store.CondaProxyCatalogPath(coordinate.Subdir), force)
	if err != nil {
		respondErr(w, err)
		return
	}
	plan := &store.CondaProxyAdmission{CatalogDigest: catalogDigest, Generations: catalog.admissions}
	if catalog.artifact.Digest != catalogDigest {
		respondErr(w, store.ErrSourceChanged)
		return
	}
	if _, err := s.DB.CondaProxyBinding(ctx, i, repo, path, *plan); err != nil {
		respondErr(w, err)
		return
	}
	ctx = context.WithValue(ctx, condaProxyContextKey{}, plan)
	resolved, err := s.resolveProxy(ctx, i, repo, path, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved.condaProxy = plan
	if len(channel) > 0 {
		resolved.condaProxyChannel = channel[0]
	}
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillCondaProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchCondaProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchCondaProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	subdir, catalog := strings.CutPrefix(lease.Path, "conda-catalog/")
	remotePath := subdir + "/repodata.json"
	var entry conda.ProxyCatalogRecord
	var plan *store.CondaProxyAdmission
	if !catalog {
		plan, _ = ctx.Value(condaProxyContextKey{}).(*store.CondaProxyAdmission)
		if plan == nil {
			return store.RetrievalResult{Failure: "upstream_conda_binding_changed"}
		}
		var err error
		entry, err = s.DB.CondaProxyBinding(ctx, i, repo, lease.Path, *plan)
		if err != nil {
			return store.RetrievalResult{Failure: "upstream_conda_binding_changed"}
		}
		remotePath = entry.Path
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
	response, err := endpoint.Get(ctx, remotePath, http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}})
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, CondaProxy: plan}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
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
			result.Failure = s.stageCondaProxyCatalog(ctx, i, subdir, response.Body, &result)
		} else {
			result.Failure = s.stageCondaProxyArchive(ctx, i, entry, response, &result)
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

func (s *Server) stageCondaProxyCatalog(ctx context.Context, i store.Identity, subdir string, input io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(conda.MaxRepodataBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	entries, err := conda.ParseProxyRepodata(ctx, raw, subdir, s.NativeVersionLimit, limit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	catalog := make(map[string]conda.ProxyCatalogRecord, len(entries))
	for _, entry := range entries {
		catalog[entry.Path] = entry
	}
	metadata, err := json.Marshal(catalog, json.Deterministic(true))
	if err != nil || int64(len(metadata)) > limit {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.CondaProxyCatalogMedia, metadata
	return ""
}

func (s *Server) stageCondaProxyArchive(ctx context.Context, i store.Identity, entry conda.ProxyCatalogRecord,
	response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > conda.MaxArchiveBytes {
		return "upstream_archive_budget"
	}
	checksum := crypt.CompatibilityHash("md5")
	reader := io.TeeReader(io.LimitReader(response.Body, conda.MaxArchiveBytes+1), checksum)
	object, err := s.Blobs.Put(ctx, i.Tenant, reader, entry.SHA256, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > conda.MaxArchiveBytes {
		return "upstream_transfer_failure"
	}
	if object.Size != entry.Size || hex.EncodeToString(checksum.Sum(nil)) != entry.MD5 {
		return "upstream_integrity_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	coordinate, ok := conda.ParsePath(entry.Path)
	if !ok {
		return "upstream_archive_invalid"
	}
	metadata, err := conda.Inspect(ctx, file, object.Size, coordinate)
	if err != nil {
		return "upstream_archive_invalid"
	}
	encoded, err := json.Marshal(store.CondaPackage{Package: metadata, MD5: entry.MD5, Validated: true}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, coordinate.MediaType(), encoded
	return ""
}
