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
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/klauspost/compress/zstd"
)

func (s *Server) conda(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if repo.Mode == "group" {
		s.serveCondaGroup(w, r, i, repo, request)
		return
	}
	if repo.Mode == "proxy" && s.serveCondaProxySnapshot(w, r, i, repo, request) {
		return
	}
	if subdir, name, found := strings.Cut(request, "/"); found && conda.ValidSubdir(subdir) &&
		condaIndexName(name) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read Conda channel metadata with GET or HEAD.")
			return
		}
		var index string
		var err error
		if repo.Mode == "proxy" {
			index, err = s.condaProxyIndex(r, i, repo, subdir)
		} else {
			index, err = s.DB.CondaRepodata(r.Context(), i, repo.Name, subdir, s.NativeVersionLimit, s.NativeMetadataBytes)
		}
		serveCondaIndex(w, r, name, index, err)
		return
	}
	if repo.Mode == "proxy" {
		s.serveCondaProxyPackage(w, r, i, repo, request)
		return
	}
	coordinate, ok := conda.ParsePath(request)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.publishConda(w, r, i, repo.Name, coordinate)
	case http.MethodGet, http.MethodHead:
		resolved, err := s.resolve(r.Context(), i, repo, request, false)
		if err == nil {
			_, err = store.ValidateCondaArtifact(resolved.artifact)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		fail(w, 405, "method_not_allowed", "Publish a Conda package with PUT or consume it with GET or HEAD.")
	}
}

func condaIndexName(name string) bool {
	name = strings.TrimSuffix(name, ".zst")
	return name == "repodata.json" || name == "current_repodata.json"
}

func serveCondaIndex(w http.ResponseWriter, r *http.Request, name, index string, err error) {
	if err != nil {
		respondErr(w, err)
		return
	}
	var body []byte
	if strings.HasSuffix(name, ".zst") {
		encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithLowerEncoderMem(true))
		if err != nil {
			respondErr(w, err)
			return
		}
		body = encoder.EncodeAll([]byte(index), nil)
		if err := encoder.Close(); err != nil {
			respondErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/zstd")
	} else {
		body = []byte(index)
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("ETag", `"sha256:`+crypt.Digest(body)+`"`)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}

func (s *Server) serveCondaGroup(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, request string) {
	channel := s.PublicURL + "/conda/" + group.Name + "/"
	ctx := r.Context()
	if request == "snapshot.json" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read the current Conda group channel with GET or HEAD.")
			return
		}
		var view store.CondaSnapshot
		if platform := r.URL.Query().Get("subdir"); platform != "" {
			if !conda.ValidSubdir(platform) || platform == "noarch" {
				respondErr(w, store.ErrNotFound)
				return
			}
			view.Platform = platform
		}
		if !s.condaGroupCatalogs(w, r, i, group, &view, forceRefresh(r)) {
			return
		}
		digest, err := s.DB.CondaGroupChannelSnapshot(ctx, i, group.Name, view, group.SourceRevision, s.NativeVersionLimit)
		if err != nil {
			respondErr(w, err)
			return
		}
		pinned := channel + "snapshots/" + digest + "/"
		if view.Platform != "" {
			pinned = channel + "snapshots/platform-" + view.Platform + "/" + digest + "/"
		}
		w.Header().Set("Cache-Control", "private, no-cache")
		writeJSON(w, 200, map[string]string{"channel": pinned, "sha256": digest})
		return
	}
	var snapshot store.CondaSnapshot
	var found bool
	if rest, pinned := strings.CutPrefix(request, "snapshots/"); pinned {
		if labeled, platform := strings.CutPrefix(rest, "platform-"); platform {
			snapshot.Platform, rest, found = strings.Cut(labeled, "/")
			if !found || !conda.ValidSubdir(snapshot.Platform) || snapshot.Platform == "noarch" {
				respondErr(w, store.ErrNotFound)
				return
			}
		}
		snapshot.Digest, request, found = strings.Cut(rest, "/")
		if !found || len(snapshot.Digest) != 64 {
			respondErr(w, store.ErrNotFound)
			return
		}
		snapshot.EntireChannel = true
	}
	subdir, name, found := strings.Cut(request, "/")
	if !found || !conda.ValidSubdir(subdir) {
		respondErr(w, store.ErrNotFound)
		return
	}
	if !s.condaGroupCatalogs(w, r, i, group, &snapshot, false) {
		return
	}
	if condaIndexName(name) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read Conda channel metadata with GET or HEAD.")
			return
		}
		index, err := s.DB.CondaGroupRepodata(ctx, i, group.Name, subdir, channel, snapshot, group.SourceRevision, s.NativeVersionLimit, s.NativeMetadataBytes)
		serveCondaIndex(w, r, name, index, err)
		return
	}
	if !snapshot.EntireChannel {
		rest, pinned := strings.CutPrefix(name, "snapshot/")
		snapshot.Digest, name, found = strings.Cut(rest, "/")
		if !pinned || !found || len(snapshot.Digest) != 64 {
			respondErr(w, store.ErrNotFound)
			return
		}
	}
	selection, err := s.DB.CondaGroupSelect(ctx, i, group.Name, subdir+"/"+name, snapshot, group.SourceRevision, s.NativeVersionLimit, nil, false)
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved := resolvedArtifact{artifact: selection.Artifact, source: selection.Source}
	if selection.Proxy != nil {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "Read Conda group archives with GET or HEAD.")
			return
		}
		// The proxy member retrieves and verifies the exact catalog-bound
		// archive under its own lease, credentials and upstream allowlist.
		resolved, err = s.resolveProxy(context.WithValue(ctx, condaProxyContextKey{}, selection.Proxy), i, selection.Source,
			selection.Artifact.Path, false)
		if err != nil {
			respondErr(w, err)
			return
		}
		resolved.condaProxy = selection.Proxy
		resolved.admissions = append(resolved.admissions, selection.Proxy.Generations...)
	}
	resolved.groups = []string{group.Name}
	resolved.groupRevisions = map[string]int64{group.Name: group.SourceRevision}
	resolved.condaGroupView = snapshot
	s.serveResolvedArtifact(w, r, i, resolved)
}

// condaGroupCatalogs resolves the platform and noarch catalogs of every proxy
// member through that member's own governed retrieval path. Only a platform
// view can include proxy members; other views leave the store to refuse them.
func (s *Server) condaGroupCatalogs(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository,
	view *store.CondaSnapshot, force bool) bool {
	if view.Platform == "" {
		return true
	}
	for _, name := range group.Settings.Members {
		member, err := s.DB.Repository(r.Context(), i, name)
		if err != nil {
			respondErr(w, err)
			return false
		}
		if member.Format != "conda" || member.Mode != "proxy" {
			continue
		}
		for _, subdir := range []string{view.Platform, "noarch"} {
			catalog, err := s.resolveProxy(r.Context(), i, member, store.CondaProxyCatalogPath(subdir), force)
			if err != nil {
				respondErr(w, err)
				return false
			}
			if view.Catalogs == nil {
				view.Catalogs = make(map[string]map[string]store.CondaGroupProxyCatalog)
			}
			if view.Catalogs[name] == nil {
				view.Catalogs[name] = make(map[string]store.CondaGroupProxyCatalog, 2)
			}
			view.Catalogs[name][subdir] = store.CondaGroupProxyCatalog{Digest: catalog.artifact.Digest, Generations: catalog.admissions}
		}
	}
	return true
}

func (s *Server) publishConda(w http.ResponseWriter, r *http.Request, i store.Identity, repo string, coordinate conda.Coordinate) {
	if r.ContentLength > conda.MaxArchiveBytes {
		fail(w, 413, "conda_archive_budget", "Reduce the Conda archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	checksum := crypt.CompatibilityHash("md5")
	body := io.TeeReader(http.MaxBytesReader(w, r.Body, conda.MaxArchiveBytes), checksum)
	object, err := s.Blobs.Put(ctx, i.Tenant, body, "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "conda_archive_budget", "Reduce the Conda archive within the upload limit.")
			return
		}
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	metadata, err := conda.Inspect(ctx, file, object.Size, coordinate)
	file.Close()
	if errors.Is(err, conda.ErrPackage) {
		fail(w, 400, "invalid_conda_archive", "Supply a bounded .conda or .tar.bz2 archive whose info/index.json matches the requested subdirectory and filename.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	encoded, err := json.Marshal(store.CondaPackage{Package: metadata, MD5: hex.EncodeToString(checksum.Sum(nil)), Validated: true}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishConda(ctx, i, repo, store.Artifact{
		Path: coordinate.Path(), Digest: object.Digest, Size: object.Size, MediaType: coordinate.MediaType(), Metadata: encoded,
	}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("X-Checksum-Sha256", object.Digest)
	w.WriteHeader(http.StatusCreated)
}
