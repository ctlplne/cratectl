// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/ngc"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	ngcGrantScope = "nvidia-download-v1"
	// ngcGrantLifetime matches the day NGC's own signed URLs last: a client
	// lists every shard of a model once and then downloads for hours.
	ngcGrantLifetime = 24 * time.Hour
)

// ngcSelection is the file a read selected, so that admission can repeat the
// selection under current policy. File is empty for the version itself.
type ngcSelection struct {
	repo  store.Repository
	model ngc.Model
	file  string
}

// nvidia serves the part of the NGC API an NVIDIA NIM container downloads a
// model with (ADR 0235), and stores versions a publisher uploads. The server
// keeps bytes and never loads a model.
func (s *Server) nvidia(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	w.Header().Set("Cache-Control", "private, no-cache")
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	if p == "token" && read {
		s.ngcToken(w, r)
		return
	}
	p, ok := strings.CutPrefix(p, "v2/")
	model, rest, parsed := ngc.ParsePath(p)
	if !ok || !parsed {
		respondErr(w, store.ErrNotFound)
		return
	}
	if rest, versioned := strings.CutPrefix(rest, "versions/"); versioned && strings.Count(rest, "/") != 0 || versioned && r.Method == http.MethodPut {
		version, file, isFile := strings.Cut(rest, "/files/")
		model.Version = version
		switch {
		case !model.Valid() || isFile && !ngc.ValidFile(file) || r.URL.RawQuery != "":
			fail(w, 400, "invalid_nvidia_path", "Name an organization, an optional team, a model, a version and a clean relative file path.")
		case r.Method == http.MethodPut && isFile:
			s.ngcUpload(w, r, i, repo, model)
		case r.Method == http.MethodPut:
			s.ngcCommit(w, r, i, repo, model)
		case read && isFile:
			s.ngcDownload(w, r, i, repo, model, file)
		default:
			ngcMethod(w)
		}
		return
	}
	version, listing := strings.CutSuffix(rest, "/files")
	model.Version = version
	switch {
	case !listing || !model.Valid():
		respondErr(w, store.ErrNotFound)
	case !read:
		ngcMethod(w)
	default:
		s.ngcListing(w, r, i, repo, model)
	}
}

func ngcMethod(w http.ResponseWriter) {
	w.Header().Set("Allow", "GET, HEAD, PUT")
	fail(w, 405, "method_not_allowed", "List and read files with GET, and publish them with PUT.")
}

// ngcToken answers the token exchange some NGC clients make before they call
// the API. It returns the caller's own token, already authenticated, and so
// creates no credential and extends none.
func (s *Server) ngcToken(w http.ResponseWriter, r *http.Request) {
	if _, _, _, directory := directoryUser(r); directory {
		fail(w, 400, "token_required", "Configure a cratectl service token as the NGC API key.")
		return
	}
	token, err := requestCredential(r)
	if err != nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "expires_in": 900})
}

// ngcVersion reads the listing of one version.
func (s *Server) ngcVersion(r *http.Request, i store.Identity, repo store.Repository, model ngc.Model) (ngc.Manifest, error) {
	if repo.Mode == "proxy" {
		_, m, err := s.ngcProxyManifest(r.Context(), i, repo, model, forceRefresh(r))
		return m, err
	}
	_, m, _, err := s.DB.NGCVersion(r.Context(), i, repo, model, "")
	return m, err
}

func (s *Server) ngcFile(r *http.Request, i store.Identity, target ngcSelection) (resolvedArtifact, error) {
	if target.repo.Mode == "proxy" {
		return s.ngcProxyFile(r.Context(), i, target, forceRefresh(r))
	}
	a, _, source, err := s.DB.NGCVersion(r.Context(), i, target.repo, target.model, target.file)
	return resolvedArtifact{artifact: a, source: source, ngc: &target}, err
}

func (s *Server) ngcDownload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, model ngc.Model, file string) {
	resolved, err := s.ngcFile(r, i, ngcSelection{repo, model, file})
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func ngcQuery(query url.Values, name string, fallback, least, most int) (int, bool) {
	if !query.Has(name) {
		return fallback, true
	}
	n, err := strconv.Atoi(query.Get(name))
	return n, err == nil && n >= least && n <= most
}

// ngcListing answers the download listing: a link, path and SHA-256 for each
// file. A client may fetch a link without its key, as it does NGC's signed
// URLs, so each link carries a sealed grant that names the caller.
func (s *Server) ngcListing(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, model ngc.Model) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	size, okSize := ngcQuery(query, "page-size", ngc.PageSize, 1, ngc.MaxPageSize)
	index, okIndex := ngcQuery(query, "page-number", 0, 0, 10000)
	known := 0
	for _, name := range []string{"path", "page-size", "page-number"} {
		if len(query[name]) == 1 {
			known++
		}
	}
	if err != nil || known != len(query) || !okSize || !okIndex {
		fail(w, 400, "invalid_nvidia_query", "Use path, page-size from 1 to 5000 and page-number from 0, each once.")
		return
	}
	m, err := s.ngcVersion(r, i, repo, model)
	if err != nil {
		respondErr(w, err)
		return
	}
	files := m.Files
	if query.Has("path") {
		f, ok := m.Find(query.Get("path"))
		if !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		files = []ngc.File{f}
	}
	total := len(files)
	files = files[min(index*size, total):min((index+1)*size, total)]
	out := ngc.Listing{URLs: []string{}, Paths: []string{}, SHA256: []*string{}, Status: ngc.Status{Code: "SUCCESS"},
		Pagination: ngc.Pagination{Index: index, Size: size, TotalResults: total, TotalPages: (total + size - 1) / size}}
	if index+1 < out.Pagination.TotalPages {
		out.Pagination.NextPage = strconv.Itoa(index + 1)
	}
	expires := time.Now().Add(ngcGrantLifetime)
	for _, f := range files {
		grant, err := s.PaginationKey.SealGrant(ngcGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name,
			model.Org, model.Team, model.Name, model.Version, f.Path}, expires)
		if err != nil {
			respondErr(w, err)
			return
		}
		out.URLs, out.Paths, out.SHA256 = append(out.URLs, s.url("/nvidia/_grant/"+grant)), append(out.Paths, f.Path), append(out.SHA256, ngc.Checksum(f.SHA256))
	}
	writeJSON(w, http.StatusOK, out)
}

// serveNGCGrant redeems a download link. The link carries no authority of
// its own: the sealed credential is authenticated again, and the repository,
// its grants and its policy are read as they are now.
func (s *Server) serveNGCGrant(w http.ResponseWriter, r *http.Request, token string) {
	fields, err := s.PaginationKey.OpenGrant(ngcGrantScope, token, time.Now())
	if err != nil || len(fields) != 10 || r.URL.RawQuery != "" || r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, 404, "not_found", "List the version's files again for new download links.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3]}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err == nil && repo.Format != store.NGCFormat {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-cache")
	s.ngcDownload(w, r, i, repo, ngc.Model{Org: fields[5], Team: fields[6], Name: fields[7], Version: fields[8]}, fields[9])
}

// ngcUpload stores one file of a version for its manifest to name.
func (s *Server) ngcUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, model ngc.Model) {
	object, err := s.Blobs.Put(r.Context(), i.Tenant, r.Body, "", r.ContentLength)
	if err == nil {
		err = s.DB.PublishNGCObject(r.Context(), i, repo.Name, store.Artifact{Path: model.ObjectPath(object.Digest), Digest: object.Digest, Size: object.Size, MediaType: store.NGCObjectMedia})
	}
	if errors.Is(err, blob.ErrLimit) {
		fail(w, 413, "nvidia_file_budget", "Reduce the file within the configured upload limit.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"sha256": object.Digest, "size": object.Size})
}

// ngcCommit publishes a version from its file list.
func (s *Server) ngcCommit(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, model ngc.Model) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, ngc.MaxManifestBytes))
	var m ngc.Manifest
	var data []byte
	if err == nil {
		m, err = ngc.Commit(raw, model)
	}
	if err == nil {
		data, err = ngc.Encode(m)
	}
	if err != nil {
		fail(w, 400, "invalid_nvidia_manifest", "Send one files list with each file's path, size and SHA-256.")
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, strings.NewReader(string(data)), crypt.Digest(data), int64(len(data)))
	if err == nil {
		err = s.DB.PublishNGCVersion(r.Context(), i, repo.Name, store.Artifact{Path: model.ManifestPath(), Digest: object.Digest, Size: object.Size, MediaType: store.NGCManifestMedia, Metadata: data})
	}
	if errors.Is(err, store.ErrNGCMissing) {
		fail(w, 422, "nvidia_file_missing", "Upload every file the manifest names to this model, then commit again.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"path": model.ManifestPath(), "sha256": object.Digest, "files": len(m.Files)})
}
