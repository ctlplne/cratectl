// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/nix"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// nixCache serves Nix binary caches (ADR 0130): nix-cache-info,
// HASH.narinfo and nar/FILEHASH.nar[.EXT].
func (s *Server) nixCache(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if p == "nix-cache-info" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "nix-cache-info is fixed; read it with GET.")
			return
		}
		w.Header().Set("Content-Type", "text/x-nix-cache-info")
		io.WriteString(w, nix.CacheInfo)
		return
	}
	if repo.Mode == "proxy" {
		s.nixProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	ctx, cancel := context.WithTimeout(r.Context(), time.Hour)
	defer cancel()
	r = r.WithContext(ctx)
	hash, isInfo := nix.NarInfoPath(p)
	digest, isNar := nix.NarDigest(p)
	if !isInfo && !isNar {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		if isNar {
			s.publishNixNar(w, r, i, repo.Name, p, digest)
		} else {
			s.publishNixInfo(w, r, i, repo.Name, p, hash)
		}
	case http.MethodGet, http.MethodHead:
		if isInfo {
			a, owner, err := s.DB.NixNarInfo(ctx, i, repo.Name, hash, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			resolved := resolvedArtifact{artifact: a, source: owner}
			if group {
				resolved.groups, resolved.groupRevisions = []string{repo.Name}, map[string]int64{repo.Name: repo.SourceRevision}
			}
			s.serveResolvedArtifact(w, r, i, resolved)
			return
		}
		if group {
			a, owner, err := s.DB.NixGroupNar(ctx, i, repo.Name, p, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: a, source: owner, groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		resolved, err := s.resolve(ctx, i, repo, p, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Upload with nix copy (PUT) or substitute with GET.")
	}
}

func (s *Server) publishNixNar(w http.ResponseWriter, r *http.Request, i store.Identity, repo, path, digest string) {
	if r.ContentLength > nix.MaxNarBytes {
		fail(w, 413, "nix_nar_budget", "Reduce the NAR within the upload limit.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, http.MaxBytesReader(w, r.Body, nix.MaxNarBytes), digest, r.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		fail(w, 400, "nix_nar_digest", "A NAR file's bytes must have the SHA-256 its name encodes.")
		return
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "nix_nar_budget", "Reduce the NAR within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishNix(r.Context(), i, repo, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: store.NixNarMedia, Metadata: []byte(`{}`)}, 0); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) publishNixInfo(w http.ResponseWriter, r *http.Request, i store.Identity, repo, path, hash string) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, nix.MaxNarInfoBytes))
	if err != nil {
		fail(w, 413, "nix_narinfo_budget", "Reduce the .narinfo within the upload limit.")
		return
	}
	info, err := nix.ParseNarInfo(raw)
	if err != nil || info.HashPart != hash {
		fail(w, 400, "invalid_nix_narinfo", "Upload a .narinfo for this store path hash whose FileHash names its NAR's SHA-256.")
		return
	}
	if len(info.Signatures) == 0 {
		fail(w, 400, "nix_narinfo_unsigned", "Sign store paths when uploading (nix copy --to 'URL?secret-key=KEY').")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, _ := json.Marshal(store.NixInfo{StorePath: info.StorePath, NarPath: info.URL, FileSHA256: info.FileSHA256, Validated: true,
		References: append([]string{}, info.References...)})
	if err := s.DB.PublishNix(r.Context(), i, repo, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: store.NixInfoMedia, Metadata: metadata}, info.FileSize); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, 409, "nix_nar_missing", "Upload the NAR the .narinfo names (with its exact size) before the .narinfo.")
			return
		}
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// nixProxy serves a read-only Nix cache proxy: upstream .narinfo files
// reach Nix unchanged under the cache policy, so Nix verifies their
// signatures; a NAR is admitted only with the SHA-256 its name encodes.
func (s *Server) nixProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Nix cache proxy is read-only; upload to a hosted cache.")
		return
	}
	if _, ok := store.NixProxyKind(p); !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.resolveProxy(r.Context(), i, repo, p, forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillNixProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, time.Hour)
	defer cancel()
	result := s.fetchNixProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchNixProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, ok := store.NixProxyKind(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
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
	limit, media, expected := int64(nix.MaxNarInfoBytes), store.NixInfoMedia, ""
	if kind == "nar" {
		limit, media = nix.MaxNarBytes, store.NixNarMedia
		expected, _ = nix.NarDigest(lease.Path)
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
	if kind == "narinfo" {
		stored, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
		if err != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		raw, err := io.ReadAll(io.LimitReader(stored, nix.MaxNarInfoBytes+1))
		stored.Close()
		info, perr := nix.ParseNarInfo(raw)
		if err != nil || perr != nil || info.HashPart+".narinfo" != lease.Path || strings.Contains(info.URL, "..") {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
