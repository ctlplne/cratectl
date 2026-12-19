// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/opkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// opkgRepository serves opkg feeds (ADR 0128): Packages, Packages.gz,
// the customer's usign Packages.sig and .ipk packages at the feed root.
func (s *Server) opkgRepository(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.opkgProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	switch p {
	case "Packages", "Packages.gz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the derived feed index with GET or HEAD.")
			return
		}
		index, err := s.DB.OPKGIndex(ctx, i, repo.Name, s.NativeVersionLimit, s.NativeMetadataBytes)
		if err != nil {
			respondErr(w, err)
			return
		}
		media := "text/plain; charset=utf-8"
		if p == "Packages.gz" {
			if index, err = opkg.Gzip(index); err != nil {
				respondErr(w, err)
				return
			}
			media = "application/gzip"
		}
		w.Header().Set("Content-Type", media)
		w.Header().Set("ETag", `"sha256:`+crypt.Digest(index)+`"`)
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, p, time.Time{}, bytes.NewReader(index))
		return
	case store.OPKGSignaturePath:
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			a, err := s.DB.OPKGSignature(ctx, i, repo.Name, s.NativeVersionLimit, s.NativeMetadataBytes)
			if err != nil {
				respondErr(w, err)
				return
			}
			file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
			if err != nil {
				respondErr(w, err)
				return
			}
			defer file.Close()
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("ETag", `"sha256:`+a.Digest+`"`)
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, p, a.Created, file)
		case http.MethodPut:
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, opkg.MaxSignatureBytes))
			if err != nil || !opkg.ValidSignature(raw) {
				fail(w, 400, "invalid_opkg_signature", "Supply the usign signature (usign -S -m Packages) of the live Packages.")
				return
			}
			object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
			if err != nil {
				respondErr(w, err)
				return
			}
			if err := s.DB.PublishOPKGSignature(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.OPKGSignatureMedia},
				s.NativeVersionLimit, s.NativeMetadataBytes); err != nil {
				respondErr(w, err)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Publish the usign Packages.sig with PUT or read it with GET.")
		}
		return
	}
	if !opkg.ValidFileName(p) {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if group {
			fail(w, 405, "method_not_allowed", "Publish to a hosted member of the group.")
			return
		}
		s.publishOPKG(w, r, i, repo.Name, p)
	case http.MethodGet, http.MethodHead:
		if group {
			a, owner, err := s.DB.OPKGGroupPackage(ctx, i, repo.Name, p, repo.SourceRevision)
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
		fail(w, 405, "method_not_allowed", "Publish an .ipk with PUT or consume it with GET or HEAD.")
	}
}

func opkgMetadata(p opkg.Package) ([]byte, error) {
	return json.Marshal(store.OPKGPackage{Control: p.Control, Name: p.Name, Version: p.Version, Arch: p.Arch, Validated: true})
}

func (s *Server) publishOPKG(w http.ResponseWriter, r *http.Request, i store.Identity, repo, path string) {
	if r.ContentLength > opkg.MaxPackageBytes {
		fail(w, 413, "opkg_package_budget", "Reduce the package within the upload limit.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, http.MaxBytesReader(w, r.Body, opkg.MaxPackageBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "opkg_package_budget", "Reduce the package within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(r.Context(), i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	pkg, err := opkg.Inspect(file, object.Size)
	file.Close()
	if errors.Is(err, opkg.ErrPackage) {
		fail(w, 400, "invalid_opkg_package", "Publish an .ipk (ipkg-build output) whose control file names a valid package, version and architecture.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if pkg.FileName() != path {
		fail(w, 409, "opkg_coordinate_mismatch", "Publish to NAME_VERSION_ARCH.ipk as named in the package's control file.")
		return
	}
	metadata, err := opkgMetadata(pkg)
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishOPKG(r.Context(), i, repo, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size, MediaType: store.OPKGMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}

type opkgProxyContextKey struct{}

// opkgProxy serves a read-only opkg proxy: the upstream's Packages,
// Packages.gz and Packages.sig reach opkg unchanged under the cache policy,
// so opkg verifies the upstream's usign key; a package is admitted only with
// the SHA256sum the cached Packages.gz lists for it.
func (s *Server) opkgProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "An opkg proxy is read-only; publish to a hosted feed.")
		return
	}
	kind, ok := store.OPKGProxyKind(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx, force := r.Context(), forceRefresh(r)
	if kind == "package" {
		index, err := s.resolveProxy(ctx, i, repo, "Packages.gz", force)
		if err != nil {
			respondErr(w, err)
			return
		}
		f, err := s.Blobs.OpenVerified(ctx, i.Tenant, index.artifact.Digest, index.artifact.Size)
		if err != nil {
			respondErr(w, err)
			return
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			respondErr(w, store.ErrConflict)
			return
		}
		text, err := io.ReadAll(io.LimitReader(z, opkg.MaxIndexBytes+1))
		f.Close()
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		digests, err := opkg.IndexDigests(text)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		expected, listed := digests[p]
		if !listed || !validDigest(expected) {
			respondErr(w, store.ErrNotFound)
			return
		}
		ctx = context.WithValue(ctx, opkgProxyContextKey{}, expected)
	}
	resolved, err := s.resolveProxy(ctx, i, repo, p, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillOPKGProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 30*time.Minute)
	defer cancel()
	result := s.fetchOPKGProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchOPKGProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, ok := store.OPKGProxyKind(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	expected, _ := ctx.Value(opkgProxyContextKey{}).(string)
	if kind == "package" && expected == "" {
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
	limit, media := int64(opkg.MaxIndexBytes), store.OPKGUpstreamIndex
	switch kind {
	case "signature":
		limit, media = opkg.MaxSignatureBytes, store.OPKGSignatureMedia
	case "package":
		limit, media = opkg.MaxPackageBytes, store.OPKGMedia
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
	case "signature":
		raw, err := io.ReadAll(io.LimitReader(stored, opkg.MaxSignatureBytes+1))
		if err != nil || !opkg.ValidSignature(raw) {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "package":
		pkg, err := opkg.Inspect(stored, object.Size)
		if err != nil || pkg.FileName() != lease.Path {
			result.Failure = "upstream_archive_invalid"
			return result
		}
	}
	result.Object, result.MediaType = &object, media
	return result
}
