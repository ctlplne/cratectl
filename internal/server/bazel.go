// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/bazelreg"
	"ctlplne.dev/cratectl/internal/store"
)

// bazel serves a hosted Bazel module registry (ADR 0112).
func (s *Server) bazel(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.bazelProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" && repo.Mode != "group" {
		respondErr(w, store.ErrNotFound)
		return
	}
	group := repo.Mode == "group"
	if group && (r.Method == http.MethodGet || r.Method == http.MethodHead) && s.bazelGroupFromProxy(w, r, i, repo, p) {
		return
	}
	if c, ok := bazelreg.ParseArchivePath(p); ok {
		if group && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			archive, _, owner, err := s.DB.BazelGroupArchive(r.Context(), i, repo.Name, c, repo.SourceRevision)
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: archive, source: owner,
				groups: []string{repo.Name}, groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}})
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.publishBazelModule(w, r, i, repo, c, p)
		case http.MethodGet, http.MethodHead:
			s.serveArtifact(w, r, i, repo, p)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Download archives with GET; publish one with PUT.")
		}
		return
	}
	if c, name, ok := bazelreg.ParsePatchPath(p); ok {
		switch {
		case r.Method == http.MethodPut && !group:
			s.publishBazelPatch(w, r, i, repo, c, p)
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			s.serveBazelPatch(w, r, i, repo, c, name)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Upload a version's patch with PUT before its archive; read it with GET. A group is read-only.")
		}
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Registry files are read-only; publish a source archive with PUT archives/NAME/VERSION/NAME-VERSION.tar.gz, after its patches.")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "bazel_registry.json":
		s.writeBazelFile(w, r, "application/json", []byte("{}\n"))
	case len(parts) == 3 && parts[0] == "modules" && parts[2] == "metadata.json":
		var versions []string
		var err error
		if group {
			versions, err = s.DB.BazelGroupVersions(r.Context(), i, repo.Name, parts[1], repo.SourceRevision, s.NativeVersionLimit)
		} else {
			versions, err = s.DB.BazelVersions(r.Context(), i, repo.Name, parts[1], s.NativeVersionLimit)
		}
		if err == nil && len(versions) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		// A version is yanked by the store.BazelYankKey property on its
		// source archive; only listed versions are named.
		var yanked map[string]string
		if group {
			yanked, err = s.DB.BazelGroupYanked(r.Context(), i, repo.Name, parts[1], repo.SourceRevision)
		} else {
			yanked, err = s.DB.BazelYanked(r.Context(), i, repo.Name, parts[1])
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		listed := map[string]string{}
		for _, v := range versions {
			if reason, ok := yanked[v]; ok {
				listed[v] = reason
			}
		}
		body, err := json.Marshal(map[string]any{"homepage": "", "maintainers": []any{}, "versions": versions, "yanked_versions": listed})
		if err != nil {
			respondErr(w, err)
			return
		}
		s.writeBazelFile(w, r, "application/json", body)
	case len(parts) == 4 && parts[0] == "modules" && (parts[3] == "MODULE.bazel" || parts[3] == "source.json"):
		c := bazelreg.Coordinate{Name: parts[1], Version: parts[2]}
		if !bazelreg.ValidName(c.Name) || !bazelreg.ValidVersion(c.Version) {
			respondErr(w, store.ErrNotFound)
			return
		}
		var archive store.Artifact
		var module store.BazelModule
		owner := repo
		var err error
		if group {
			archive, module, owner, err = s.DB.BazelGroupArchive(r.Context(), i, repo.Name, c, repo.SourceRevision)
		} else {
			archive, module, err = s.DB.BazelModuleArchive(r.Context(), i, repo.Name, c)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		if parts[3] == "MODULE.bazel" {
			s.writeBazelFile(w, r, "text/plain; charset=utf-8", []byte(module.ModuleFile))
			return
		}
		// The version's source is its archive with every patch it sealed;
		// while any patch is unavailable the source is withheld.
		if _, err := s.DB.BazelPatches(r.Context(), i, owner.Name, group && repo.RequireReview, c, module); err != nil {
			respondErr(w, err)
			return
		}
		digest, err := hex.DecodeString(archive.Digest)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		source := map[string]any{"url": s.url("/bazel/" + repo.Name + "/" + bazelreg.ArchivePath(c)),
			"integrity": "sha256-" + base64.StdEncoding.EncodeToString(digest), "strip_prefix": module.StripPrefix}
		if len(module.Patches) > 0 {
			source["patches"], source["patch_strip"] = module.Patches, module.PatchStrip
		}
		body, err := json.Marshal(source)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.writeBazelFile(w, r, "application/json", body)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// bazelGroupFromProxy serves a group's request for a module that no hosted
// member holds from the first proxy member offering it (its upstream
// metadata.json resolves), through the group. It reports whether it
// answered.
func (s *Server) bazelGroupFromProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, p string) bool {
	if _, hosted := bazelreg.ParseArchivePath(p); hosted {
		return false
	}
	_, c, _, ok := store.ParseBazelProxyPath(p)
	if !ok {
		return false
	}
	ctx := r.Context()
	versions, err := s.DB.BazelGroupVersions(ctx, i, group.Name, c.Name, group.SourceRevision, s.NativeVersionLimit)
	if err == nil && len(versions) > 0 {
		return false
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		respondErr(w, err)
		return true
	}
	proxies, err := s.DB.BazelGroupProxies(ctx, i, group.Name, c.Name, group.SourceRevision)
	if err != nil {
		respondErr(w, err)
		return true
	}
	for _, proxy := range proxies {
		_, err := s.resolveProxy(ctx, i, proxy, store.BazelProxyPrefix+"modules/"+c.Name+"/metadata.json", forceRefresh(r))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		s.bazelProxyAs(w, r, i, proxy, p, &group)
		return true
	}
	return false
}

func (s *Server) writeBazelFile(w http.ResponseWriter, r *http.Request, media string, body []byte) {
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// serveBazelPatch serves a patch a published version sealed, from the
// repository, or a group's member, that serves the version, while all of the
// version's patches are available with the bytes it sealed (ADR 0211).
func (s *Server) serveBazelPatch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c bazelreg.Coordinate, name string) {
	group := repo.Mode == "group"
	var module store.BazelModule
	owner := repo
	var err error
	if group {
		_, module, owner, err = s.DB.BazelGroupArchive(r.Context(), i, repo.Name, c, repo.SourceRevision)
	} else {
		_, module, err = s.DB.BazelModuleArchive(r.Context(), i, repo.Name, c)
	}
	if err == nil && module.Patches[name] == "" {
		err = store.ErrNotFound
	}
	var patches map[string]store.Artifact
	if err == nil {
		patches, err = s.DB.BazelPatches(r.Context(), i, owner.Name, group && repo.RequireReview, c, module)
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved := resolvedArtifact{artifact: patches[name], source: owner}
	if group {
		resolved.groups, resolved.groupRevisions = []string{repo.Name}, map[string]int64{repo.Name: repo.SourceRevision}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// publishBazelPatch stores a patch for a version whose archive is not yet
// published; the archive seals it (ADR 0211).
func (s *Server) publishBazelPatch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c bazelreg.Coordinate, p string) {
	const action = "Upload a unified diff of at most 1 MiB that leaves MODULE.bazel alone, before the version's archive."
	if r.ContentLength > bazelreg.MaxPatchBytes {
		fail(w, 413, "bazel_patch_budget", action)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, bazelreg.MaxPatchBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "bazel_patch_budget", action)
			return
		}
		respondErr(w, err)
		return
	}
	if bazelreg.InspectPatch(body) != nil {
		fail(w, 400, "invalid_bazel_patch", action)
		return
	}
	object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(body), "", int64(len(body)))
	if err != nil {
		respondErr(w, err)
		return
	}
	_, name, _ := bazelreg.ParsePatchPath(p)
	metadata, err := json.Marshal(store.BazelPatch{Name: c.Name, Version: c.Version, Patch: name, Validated: true})
	if err == nil {
		err = s.DB.PublishBazelPatch(r.Context(), i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.BazelPatchMedia, Metadata: metadata})
	}
	switch {
	case errors.Is(err, store.ErrBazelVersionSealed):
		fail(w, 409, "bazel_version_published", "This version's archive is published and sealed its patches; publish a new version.")
	case errors.Is(err, store.ErrMetadataLimit):
		fail(w, 413, "bazel_patch_budget", "A version holds at most 64 patches.")
	case err != nil:
		respondErr(w, err)
	default:
		w.WriteHeader(http.StatusCreated)
	}
}

// publishBazelModule stores a source archive whose own MODULE.bazel declares
// the coordinate, sealing the patches uploaded for its version before it with
// the patch_strip the request names.
func (s *Server) publishBazelModule(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, c bazelreg.Coordinate, p string) {
	if r.ContentLength > bazelreg.MaxArchiveBytes {
		fail(w, 413, "bazel_archive_budget", "Reduce the source archive within the upload limit.")
		return
	}
	patchStrip := 0
	if raw := r.URL.Query().Get("patch_strip"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > bazelreg.MaxPatchStrip || strconv.Itoa(n) != raw {
			fail(w, 400, "invalid_patch_strip", "Name patch_strip as a whole number from 0 to 16.")
			return
		}
		patchStrip = n
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	object, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, bazelreg.MaxArchiveBytes), "", r.ContentLength)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, 413, "bazel_archive_budget", "Reduce the source archive within the upload limit.")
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
	module, err := bazelreg.Inspect(ctx, io.Reader(file), c)
	file.Close()
	if ctx.Err() != nil {
		respondErr(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, 400, "invalid_bazel_archive", "Upload a gzip tar with one top-level directory whose MODULE.bazel declares module(name, version) matching the path.")
		return
	}
	metadata, err := json.Marshal(store.BazelModule{Name: c.Name, Version: c.Version, ModuleFile: string(module.ModuleFile), StripPrefix: module.StripPrefix, Validated: true})
	if err != nil {
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishBazelModule(ctx, i, repo.Name, store.Artifact{Path: p, Digest: object.Digest, Size: object.Size, MediaType: store.BazelArchiveMedia, Metadata: metadata}, patchStrip); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
