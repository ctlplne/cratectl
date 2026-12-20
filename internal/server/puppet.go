// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/puppetmod"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
)

// puppet serves a hosted Puppet Forge v3 subset (ADR 0115).
func (s *Server) puppet(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.puppetProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if c, ok := puppetmod.ParseFilePath(p); ok {
		if group && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			archive, source, err := s.DB.PuppetGroupArchive(r.Context(), i, repo.Name, p, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: archive, source: source,
				groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.publishPuppetRelease(w, r, i, repo, c, p)
		case http.MethodGet, http.MethodHead:
			s.serveArtifact(w, r, i, repo, p)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Download releases with GET; publish one with PUT.")
		}
		return
	}
	// A proxy member's pinned file, through a group: only for a module no
	// hosted member owns.
	if c, _, ok := store.ParsePuppetProxyFilePath(p); ok && group && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if proxy, ok := s.puppetGroupProxy(w, r, i, repo, c.Owner, c.Name); ok {
			s.puppetProxy(w, r.WithContext(context.WithValue(r.Context(), puppetGroupKey{}, repo)), i, proxy, p)
		}
		return
	}
	if p == "v3/releases" && r.Method == http.MethodPost {
		if group {
			w.Header().Set("Allow", "GET, HEAD")
			fail(w, 405, "method_not_allowed", "A Puppet group is read-only; publish to a hosted member.")
			return
		}
		s.publishPuppetForgeRelease(w, r, i, repo)
		return
	}
	if (p == "v3/modules" || strings.HasPrefix(p, "v3/modules/")) && !group && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.puppetModules(w, r, i, repo, strings.TrimPrefix(strings.TrimPrefix(p, "v3/modules"), "/"))
		return
	}
	if p != "v3/releases" || r.Method != http.MethodGet && r.Method != http.MethodHead {
		respondErr(w, store.ErrNotFound)
		return
	}
	owner, name, ok := puppetmod.ParseFullName(r.URL.Query().Get("module"))
	if !ok {
		fail(w, 400, "invalid_module", "Name a module as OWNER-NAME.")
		return
	}
	var releases []store.Artifact
	var err error
	if group {
		releases, _, err = s.DB.PuppetGroupReleases(r.Context(), i, repo.Name, owner, name, repo.SourceRevision, s.NativeVersionLimit)
		if errors.Is(err, store.ErrNotFound) {
			if proxy, ok := s.puppetGroupProxy(w, r, i, repo, owner, name); ok {
				s.puppetProxy(w, r.WithContext(context.WithValue(r.Context(), puppetGroupKey{}, repo)), i, proxy, p)
			}
			return
		}
	} else {
		releases, err = s.DB.PuppetReleases(r.Context(), i, repo.Name, owner, name, s.NativeVersionLimit)
	}
	if err == nil && len(releases) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	type row struct {
		version *semver.Version
		body    map[string]any
	}
	rows := make([]row, 0, len(releases))
	for _, a := range releases {
		release, err := store.ValidatePuppetArtifact(a)
		c, _ := puppetmod.ParseFilePath(a.Path)
		version, verr := semver.StrictNewVersion(c.Version)
		if err != nil || verr != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		rows = append(rows, row{version, map[string]any{"slug": c.Full() + "-" + c.Version, "version": c.Version, "metadata": release.Metadata,
			"file_uri": "/" + a.Path, "file_size": a.Size, "file_sha256": a.Digest, "file_md5": release.MD5,
			"module": map[string]any{"slug": c.Full(), "name": c.Name, "owner": map[string]string{"slug": c.Owner, "username": c.Owner}}}})
	}
	slices.SortFunc(rows, func(a, b row) int { return a.version.Compare(b.version) })
	results := make([]map[string]any, 0, len(rows))
	for _, item := range rows {
		results = append(results, item.body)
	}
	writeJSON(w, http.StatusOK, map[string]any{"pagination": map[string]any{"limit": len(results), "offset": 0, "total": len(results), "next": nil, "previous": nil}, "results": results})
}

// puppetModules serves the Forge v3 module search (GET /v3/modules?query=Q,
// with limit and offset) and one module (GET /v3/modules/OWNER-NAME) for a
// hosted repository. Each module carries its newest consumable release as
// current_release and every consumable release, newest first; current
// decisions, review and lifecycle apply as they do to release listings.
func (s *Server) puppetModules(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, slug string) {
	q := r.URL.Query()
	query := q.Get("query")
	var owner, name string
	if slug != "" {
		var ok bool
		if owner, name, ok = puppetmod.ParseFullName(slug); !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		query = "v3/files/" + owner + "-" + name + "-"
	}
	limit, offset := 20, 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			fail(w, 400, "invalid_limit", "Ask for 1 to 100 modules.")
			return
		}
		limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			fail(w, 400, "invalid_offset", "Continue from a non-negative offset.")
			return
		}
		offset = n
	}
	releases, err := s.DB.PuppetModuleSearch(r.Context(), i, repo.Name, query, s.NativeVersionLimit)
	if err != nil {
		respondErr(w, err)
		return
	}
	type release struct {
		version *semver.Version
		body    map[string]any
	}
	modules := map[string][]release{}
	for _, a := range releases {
		document, err := store.ValidatePuppetArtifact(a)
		c, _ := puppetmod.ParseFilePath(a.Path)
		version, verr := semver.StrictNewVersion(c.Version)
		if err != nil || verr != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		if slug != "" && (c.Owner != owner || c.Name != name) {
			continue
		}
		modules[c.Full()] = append(modules[c.Full()], release{version, map[string]any{"uri": "/v3/releases/" + c.Full() + "-" + c.Version,
			"slug": c.Full() + "-" + c.Version, "version": c.Version, "metadata": document.Metadata, "file_uri": "/" + a.Path,
			"file_size": a.Size, "file_sha256": a.Digest, "file_md5": document.MD5}})
	}
	module := func(full string) map[string]any {
		list := modules[full]
		slices.SortFunc(list, func(a, b release) int { return b.version.Compare(a.version) })
		owner, name, _ := puppetmod.ParseFullName(full)
		summaries := make([]map[string]any, 0, len(list))
		for _, item := range list {
			summaries = append(summaries, map[string]any{"uri": item.body["uri"], "slug": item.body["slug"], "version": item.body["version"], "file_uri": item.body["file_uri"]})
		}
		return map[string]any{"uri": "/v3/modules/" + full, "slug": full, "name": name, "owner": map[string]string{"slug": owner, "username": owner},
			"current_release": list[0].body, "releases": summaries}
	}
	if slug != "" {
		if len(modules) == 0 {
			respondErr(w, store.ErrNotFound)
			return
		}
		writeJSON(w, http.StatusOK, module(owner+"-"+name))
		return
	}
	names := make([]string, 0, len(modules))
	for full := range modules {
		names = append(names, full)
	}
	slices.Sort(names)
	results := []map[string]any{}
	for n := offset; n < len(names) && len(results) < limit; n++ {
		results = append(results, module(names[n]))
	}
	var next any
	if offset+len(results) < len(names) {
		next = "/v3/modules?" + url.Values{"query": {query}, "limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(offset + len(results))}}.Encode()
	}
	writeJSON(w, http.StatusOK, map[string]any{"pagination": map[string]any{"limit": limit, "offset": offset, "total": len(names), "next": next, "previous": nil},
		"results": results})
}

// publishPuppetRelease stores a release whose metadata.json declares the
// file name's module and version.
func (s *Server) publishPuppetRelease(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c puppetmod.Coordinate, p string) {
	if r.ContentLength > puppetmod.MaxArchiveBytes {
		fail(w, 413, "puppet_release_budget", "Reduce the release archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	checksum := crypt.CompatibilityHash("md5")
	object, err := s.Blobs.Put(ctx, i.Tenant, io.TeeReader(http.MaxBytesReader(w, r.Body, puppetmod.MaxArchiveBytes), checksum), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "puppet_release_budget", "Reduce the release archive within the upload limit.")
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
	document, err := puppetmod.Inspect(ctx, file, c)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_puppet_release", "Upload a gzip tar with one top-level directory whose metadata.json names this module and version.")
		return
	}
	if err := s.storePuppetRelease(ctx, i, repo, p, object, hex.EncodeToString(checksum.Sum(nil)), string(document)); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// storePuppetRelease records an inspected release archive at its path.
func (s *Server) storePuppetRelease(ctx context.Context, i store.Identity, repo store.Repository, p string, object blob.Object, md5, document string) error {
	metadata, err := json.Marshal(store.PuppetRelease{Metadata: json.RawMessage(document), MD5: md5, Validated: true})
	if err != nil {
		return err
	}
	return s.DB.PublishPuppetRelease(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.PuppetArchiveMedia, Metadata: metadata})
}

// puppetForgeUploadParts bounds the multipart parts of one Forge upload.
const puppetForgeUploadParts = 8

var errPuppetForm = errors.New("invalid puppet forge upload form")

// publishPuppetForgeRelease accepts the Forge API's documented publication:
// POST /v3/releases with the release archive as the multipart/form-data field
// "file". The module and version come from the archive's metadata.json; the
// archive is checked as a PUT upload is.
func (s *Server) publishPuppetForgeRelease(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" {
		fail(w, 400, "invalid_puppet_upload", "Send the release archive as the multipart/form-data field file, as the Forge API takes it.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, puppetmod.MaxArchiveBytes+1<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		fail(w, 400, "invalid_puppet_upload", "Send the release archive as the multipart/form-data field file, as the Forge API takes it.")
		return
	}
	var object blob.Object
	checksum := crypt.CompatibilityHash("md5")
	found := false
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err == nil && parts == puppetForgeUploadParts {
			err = errPuppetForm
		}
		if err == nil && (part.FormName() != "file" || found) {
			_, err = io.Copy(io.Discard, io.LimitReader(part, 64<<10))
			if err == nil {
				continue
			}
		}
		if err == nil {
			found = true
			object, err = s.Blobs.Put(ctx, i.Tenant, io.TeeReader(io.LimitReader(part, puppetmod.MaxArchiveBytes+1), checksum), "", -1)
			if err == nil && object.Size > puppetmod.MaxArchiveBytes {
				err = blob.ErrLimit
			}
			if err == nil {
				continue
			}
		}
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLimit):
			fail(w, 413, "puppet_release_budget", "Reduce the release archive within the upload limit.")
		case errors.Is(err, errPuppetForm) || !found:
			fail(w, 400, "invalid_puppet_upload", "Send the release archive as the multipart/form-data field file, as the Forge API takes it.")
		default:
			respondErr(w, err)
		}
		return
	}
	if !found {
		fail(w, 400, "invalid_puppet_upload", "Send the release archive as the multipart/form-data field file, as the Forge API takes it.")
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	c, document, err := puppetmod.Identify(ctx, file)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_puppet_release", "Upload a gzip tar with one top-level directory whose metadata.json names a valid module and version.")
		return
	}
	if err := s.storePuppetRelease(ctx, i, repo, c.FilePath(), object, hex.EncodeToString(checksum.Sum(nil)), string(document)); err != nil {
		respondErr(w, err)
		return
	}
	slug := c.Full() + "-" + c.Version
	writeJSON(w, http.StatusCreated, map[string]any{"uri": "/v3/releases/" + slug, "slug": slug, "file_uri": "/" + c.FilePath()})
}

// puppetGroupKey carries the group a proxy member answers through, so the
// group's review applies when the proxy serves a release.
type puppetGroupKey struct{}

// puppetGroupProxy selects the proxy member that answers for a module no
// hosted member owns: the first, in member order or as the namespace owner
// names it, whose source lists the module. A proxy that cannot answer fails
// the request instead of passing the module to a later member. It writes
// the response when it selects none.
func (s *Server) puppetGroupProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, owner, name string) (store.Repository, bool) {
	proxies, err := s.DB.PuppetGroupProxies(r.Context(), i, group.Name, owner, name, group.SourceRevision)
	if err == nil {
		err = store.ErrNotFound
	}
	for _, proxy := range proxies {
		var releases []store.PuppetProxyRelease
		if releases, _, err = s.puppetProxyCatalog(r.Context(), i, proxy, owner, name, forceRefresh(r)); err == nil && len(releases) > 0 {
			return proxy, true
		}
		if err == nil {
			err = store.ErrNotFound
		}
		if !errors.Is(err, store.ErrNotFound) {
			break
		}
	}
	respondErr(w, err)
	return store.Repository{}, false
}
