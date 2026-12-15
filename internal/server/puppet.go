// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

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
			s.serveArtifact(w, r, i, repo.Name, p)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Download releases with GET; publish one with PUT.")
		}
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
	metadata, err := json.Marshal(store.PuppetRelease{Metadata: document, MD5: hex.EncodeToString(checksum.Sum(nil)), Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishPuppetRelease(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.PuppetArchiveMedia, Metadata: metadata}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
