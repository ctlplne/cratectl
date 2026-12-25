// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
	"ctlplne.dev/cratectl/internal/ziparchive"
)

// The editor appends its operation to the primary URL (which requests
// redirection) and to the fallback URL. Serve the pinned bytes directly.
func validVSIXAssetQuery(asset, query string) bool {
	if asset == vsix.ManifestAsset {
		return query == ""
	}
	if asset != vsix.ArchiveAsset {
		return false
	}
	switch query {
	case "", "redirect=true", "install=true", "update=true", "redirect=true&install=true", "redirect=true&update=true":
		return true
	}
	return false
}

func (s *Server) vsixGallery(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, path string) {
	w.Header().Set("Cache-Control", "private, no-cache")
	if strings.HasPrefix(path, vsix.GalleryPath) {
		s.vsixQuery(w, r, i, repo, path)
		return
	}
	c, direct := vsix.ParsePath(path)
	var pin, asset string
	if direct {
		if r.URL.RawQuery != "" {
			respondErr(w, store.ErrNotFound)
			return
		}
		if r.Method == http.MethodPut {
			s.publishVSIX(w, r, i, repo.Name, c)
			return
		}
		if repo.Mode != "hosted" {
			respondErr(w, store.ErrNotFound)
			return
		}
		asset = vsix.ArchiveAsset
	} else {
		parts := strings.SplitN(path, "/", 6)
		if len(parts) != 5 || parts[0] != "assets" || !digestRule.MatchString(parts[3]) {
			respondErr(w, store.ErrNotFound)
			return
		}
		c = vsix.Coordinate{ID: parts[1], Version: parts[2]}
		pin, asset = parts[3], parts[4]
		if !c.Valid() || !validVSIXAssetQuery(asset, r.URL.RawQuery) {
			respondErr(w, store.ErrNotFound)
			return
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		if direct && repo.Mode == "hosted" {
			w.Header().Set("Allow", "GET, HEAD, PUT")
		}
		fail(w, 405, "method_not_allowed", "Use GET or HEAD for an asset and PUT for a hosted VSIX.")
		return
	}
	var resolved resolvedArtifact
	var err error
	if repo.Mode == "proxy" {
		resolved, err = s.editorProxyArchive(r.Context(), i, repo, c.Path(), pin, store.VSIXCatalogPath, forceRefresh(r))
	} else {
		resolved.artifact, resolved.source, err = s.DB.VSIXArtifact(r.Context(), i, repo, c.Path())
		resolved.selectedAtSnapshot = true
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	if pin != "" && pin != resolved.artifact.Digest {
		respondErr(w, store.ErrConflict)
		return
	}

	if repo.Mode == "group" {
		resolved.groups = []string{repo.Name}
		resolved.groupRevisions = map[string]int64{repo.Name: repo.SourceRevision}
	}
	if asset == vsix.ManifestAsset {
		s.serveVSIXManifest(w, r, i, resolved, c)
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+c.ID+"-"+c.Version+`.vsix"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// Serve the exact extension/package.json, including client-specific fields
// which are not part of the search projection. Check access again after
// reading the archive, just as for the VSIX download.
func (s *Server) serveVSIXManifest(w http.ResponseWriter, r *http.Request, i store.Identity, resolved resolvedArtifact, c vsix.Coordinate) {
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	a := resolved.artifact
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	_, manifest, err := vsix.Inspect(ctx, f, a.Size, c)
	f.Close()
	if err != nil {
		respondErr(w, err)
		return
	}
	current, err := s.guardResolved(ctx, i, resolved)
	if err != nil {
		respondErr(w, err)
		return
	}
	if current.Digest != a.Digest {
		respondErr(w, store.ErrConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(manifest)+`"`)
	http.ServeContent(w, r, "package.json", a.Created, bytes.NewReader(manifest))
}

func (s *Server) inspectVSIX(ctx context.Context, i store.Identity, obj blob.Object, c vsix.Coordinate) ([]byte, error) {
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, obj.Digest, obj.Size)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, _, err := vsix.Inspect(ctx, f, obj.Size, c)
	if err != nil {
		return nil, err
	}
	return json.Marshal(store.VSIXVersion{Extension: p, Validated: true}, json.Deterministic(true))
}

func (s *Server) replicationDeriveVSIX(ctx context.Context, i store.Identity, e *store.ReplicationEntry, obj blob.Object) string {
	c, ok := vsix.ParsePath(e.Path)
	if !ok {
		return "upstream_metadata_invalid"
	}
	metadata, err := s.inspectVSIX(ctx, i, obj, c)
	if errors.Is(err, vsix.ErrExtension) || errors.Is(err, ziparchive.ErrArchive) {
		return "upstream_archive_invalid"
	}
	if err != nil {
		return "upstream_integrity_failure"
	}
	e.Metadata, e.MediaType = metadata, store.VSIXMedia
	return ""
}

func (s *Server) publishVSIX(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, c vsix.Coordinate) {
	key := r.Header.Get("Idempotency-Key")
	if len(r.Header.Values("Idempotency-Key")) > 1 || key != "" && (len(key) < 8 || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00")) {
		fail(w, 400, "invalid_extension_publication", "Use an optional 8–128 character Idempotency-Key.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	if r.ContentLength > vsix.UploadBytes {
		fail(w, 413, "extension_size", "Supply a VSIX within the upload limit.")
		return
	}
	obj, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, vsix.UploadBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "extension_size", "Supply a VSIX within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	metadata, err := s.inspectVSIX(ctx, i, obj, c)
	if errors.Is(err, vsix.ErrExtension) || errors.Is(err, ziparchive.ErrArchive) {
		fail(w, 400, "invalid_extension", "Supply a universal VSIX whose package.json and VSIX identity match this publisher, name and version.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	fingerprint := crypt.Digest([]byte("vsix.extension.published\n" + repo + "\n" + c.Path() + "\n" + obj.Digest))
	err = s.DB.PublishVSIX(ctx, i, repo, key, fingerprint, store.Artifact{Path: c.Path(), Digest: obj.Digest, Size: obj.Size, MediaType: store.VSIXMedia, Metadata: metadata})
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", obj.Digest)
	w.WriteHeader(http.StatusCreated)
}
