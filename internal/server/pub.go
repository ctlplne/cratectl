// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/Masterminds/semver/v3"
)

const (
	pubMedia         = "application/vnd.pub.v2+json"
	pubUploadParts   = 16
	pubUploadField   = 4096
	pubUploadTimeout = 10 * time.Minute
)

// pubProtocolResponse marks a pub repository request, whose errors are
// {"error":{"code","message"}} objects, as the hosted repository spec says.
type pubProtocolResponse struct{ http.ResponseWriter }

func (w pubProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w pubProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

// pub serves the hosted pub repository API (v2) at /pub/REPOSITORY: package
// version listings, archives and publication by dart pub publish.
func (s *Server) pub(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	base := "/pub/" + repo.Name
	if repo.Mode == "proxy" {
		s.pubProxy(w, r, i, repo, base, p)
		return
	}
	if repo.Mode == "group" {
		s.pubGroup(w, r, i, repo, base, p)
		return
	}
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	switch {
	case p == "api/packages/versions/new":
		if pubRead(w, r) {
			s.pubNewUpload(w, r, i, repo, base)
		}
	case p == "api/packages/versions/upload":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method_not_allowed", "Upload a package archive with POST multipart/form-data.")
			return
		}
		s.pubUpload(w, r, i, repo, base)
	case strings.HasPrefix(p, "api/packages/versions/finalize/"):
		if pubRead(w, r) {
			s.pubFinalize(w, r, i, repo, strings.TrimPrefix(p, "api/packages/versions/finalize/"))
		}
	case strings.HasPrefix(p, "api/packages/") && !strings.Contains(strings.TrimPrefix(p, "api/packages/"), "/"):
		if pubRead(w, r) {
			s.pubPackage(w, r, i, repo, base, strings.TrimPrefix(p, "api/packages/"))
		}
	case strings.HasPrefix(p, pubpkg.ArchiveDirectory):
		if _, _, ok := pubpkg.ParseArchivePath(p); !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		if pubRead(w, r) {
			resolved, err := s.resolve(r.Context(), i, repo, p, false)
			if err == nil {
				_, err = store.ValidatePubArtifact(resolved.artifact)
			}
			if err != nil {
				respondErr(w, err)
				return
			}
			s.serveResolvedArtifact(w, r, i, resolved)
		}
	default:
		respondErr(w, store.ErrNotFound)
	}
}

func pubRead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	fail(w, 405, "method_not_allowed", "Read the repository with GET; publish with dart pub publish.")
	return false
}

func (s *Server) writePubJSON(w http.ResponseWriter, r *http.Request, status int, value any) {
	body, err := json.Marshal(value, json.Deterministic(true))
	if err == nil && int64(len(body)) > s.NativeMetadataBytes {
		err = store.ErrMetadataLimit
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", pubMedia)
	w.Header().Set("Cache-Control", "private, no-cache")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// pubPackage lists the current versions of one package, oldest first, with
// the newest stable version (or newest prerelease if none is stable) as
// latest. Archive URLs share the repository prefix, so clients send the same
// token for them.
func (s *Server) pubPackage(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base, name string) {
	if !pubpkg.ValidName(name) {
		respondErr(w, store.ErrNotFound)
		return
	}
	entries, err := s.DB.PubVersions(r.Context(), i, repo.Name, name, s.NativeVersionLimit)
	s.writePubEntries(w, r, name, entries, err, func(e store.PubEntry) string { return base + "/" + pubpkg.ArchivePath(name, e.Version.Version) })
}

// writePubEntries answers a package listing: versions oldest first, each with
// its archive URL from locate, and the newest stable version (or the newest
// prerelease if none is stable) as latest. No versions answer 404.
func (s *Server) writePubEntries(w http.ResponseWriter, r *http.Request, name string, entries []store.PubEntry, err error, locate func(store.PubEntry) string) {
	if err == nil && len(entries) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	slices.SortFunc(entries, func(a, b store.PubEntry) int {
		left, _ := semver.StrictNewVersion(a.Version.Version)
		right, _ := semver.StrictNewVersion(b.Version.Version)
		return left.Compare(right)
	})
	versions := make([]map[string]any, 0, len(entries))
	latest := -1
	for n, entry := range entries {
		versions = append(versions, map[string]any{"version": entry.Version.Version, "archive_url": s.url(locate(entry)),
			"archive_sha256": entry.Digest, "pubspec": entry.Version.Pubspec, "published": entry.Created.UTC().Format(time.RFC3339)})
		if v, _ := semver.StrictNewVersion(entry.Version.Version); v.Prerelease() == "" || latest < 0 {
			latest = n
		} else if current, _ := semver.StrictNewVersion(entries[latest].Version.Version); current.Prerelease() != "" {
			latest = n
		}
	}
	s.writePubJSON(w, r, http.StatusOK, map[string]any{"name": name, "latest": versions[latest], "versions": versions})
}

// pubGroup serves a read-only Pub group (ADR 0094): each package listing comes
// from the hosted member that owns the name, or, when no hosted member owns
// it, from the first proxy member whose source lists it, and every archive
// URL is a digest-pinned locator in the group.
func (s *Server) pubGroup(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, base, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Pub group is read-only; publish to a hosted member.")
		return
	}
	if name, ok := strings.CutPrefix(p, "api/packages/"); ok && !strings.Contains(name, "/") {
		entries, err := s.DB.PubGroupVersions(r.Context(), i, group.Name, name, group.SourceRevision, s.NativeVersionLimit)
		if errors.Is(err, store.ErrNotFound) {
			if proxy, ok := s.pubGroupProxy(w, r, i, group, name); ok {
				s.pubProxy(w, r, i, proxy, base, p)
			}
			return
		}
		s.writePubEntries(w, r, name, entries, err, func(e store.PubEntry) string {
			return base + "/" + pubpkg.PinnedPath(name, e.Version.Version, e.Digest)
		})
		return
	}
	artifact, source, err := s.DB.PubGroupArtifact(r.Context(), i, group.Name, p, group.SourceRevision)
	if name, _, _, pinned := pubpkg.ParsePinnedPath(p); pinned && errors.Is(err, store.ErrNotFound) {
		if proxy, ok := s.pubGroupProxy(w, r, i, group, name); ok {
			s.pubProxy(w, r, i, proxy, base, p)
		}
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolvedArtifact{artifact: artifact, source: source,
		groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}})
}

// pubNewUpload starts publication. Only a writer is offered an upload URL;
// the upload itself passes the write gate again.
func (s *Server) pubNewUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	if !i.CanWrite() {
		fail(w, 403, "forbidden", "A repository writer or administrator token is required to publish.")
		return
	}
	if err := s.DB.AuthorizeWrite(r.Context(), i, repo.Name); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writePubJSON(w, r, http.StatusOK, map[string]any{"url": s.url(base + "/api/packages/versions/upload"), "fields": map[string]string{}})
}

// pubUpload reads the multipart form's file part into staged, synced bytes,
// inspects the archive without running anything, and commits the version
// through the mutation journal. The response points the client at finalize.
func (s *Server) pubUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, base string) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "multipart/form-data" {
		fail(w, 400, "invalid_pub_upload", "Upload the package archive as the file field of a multipart/form-data request.")
		return
	}
	if r.ContentLength > pubpkg.MaxArchiveBytes+1<<20 {
		fail(w, 413, "pub_archive_budget", "Reduce the package archive within the upload limit.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), pubUploadTimeout)
	defer cancel()
	r.Body = http.MaxBytesReader(w, r.Body, pubpkg.MaxArchiveBytes+1<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		fail(w, 400, "invalid_pub_upload", "Upload the package archive as the file field of a multipart/form-data request.")
		return
	}
	var object blob.Object
	staged := false
	for parts := 0; ; parts++ {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || parts == pubUploadParts {
			fail(w, 400, "invalid_pub_upload", "Upload one file field in a bounded multipart/form-data request.")
			return
		}
		if part.FormName() != "file" {
			if _, err := io.Copy(io.Discard, io.LimitReader(part, pubUploadField+1)); err != nil {
				fail(w, 400, "invalid_pub_upload", "Upload one file field in a bounded multipart/form-data request.")
				return
			}
			continue
		}
		if staged {
			fail(w, 400, "invalid_pub_upload", "Upload exactly one file field.")
			return
		}
		object, err = s.Blobs.Put(ctx, i.Tenant, io.LimitReader(part, pubpkg.MaxArchiveBytes+1), "", -1)
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLimit):
			fail(w, 413, "pub_archive_budget", "Reduce the package archive within the upload limit.")
			return
		case err != nil:
			respondErr(w, err)
			return
		}
		staged = true
	}
	if !staged || object.Size > pubpkg.MaxArchiveBytes {
		fail(w, 400, "invalid_pub_upload", "Upload the package archive as the file field of a multipart/form-data request.")
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	spec, err := pubpkg.Inspect(ctx, file, object.Size)
	file.Close()
	switch {
	case ctx.Err() != nil:
		respondErr(w, ctx.Err())
		return
	case errors.Is(err, pubpkg.ErrPackage):
		fail(w, 422, "invalid_pub_package", "Publish a bounded .tar.gz with pubspec.yaml at its root declaring a valid name and version, "+
			"regular files only and contained, distinct names.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	if spec.PublishTo != "" && strings.TrimSuffix(spec.PublishTo, "/") != s.url(base) {
		fail(w, 422, "pub_publish_to", "Set publish_to in pubspec.yaml to this repository's URL, or remove it.")
		return
	}
	encoded, err := json.Marshal(store.PubVersion{Name: spec.Name, Version: spec.Version, Pubspec: spec.Document, Validated: true}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	path := pubpkg.ArchivePath(spec.Name, spec.Version)
	if err := s.DB.PublishPubVersion(ctx, i, repo.Name, store.Artifact{Path: path, Digest: object.Digest, Size: object.Size,
		MediaType: store.PubArchiveMedia, Metadata: encoded}); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Location", s.url(base+"/api/packages/versions/finalize/"+spec.Name+"/"+spec.Version))
	w.WriteHeader(http.StatusNoContent)
}

// pubFinalize confirms a publication that already committed at upload.
func (s *Server) pubFinalize(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, rest string) {
	name, version, ok := strings.Cut(rest, "/")
	if !ok || !pubpkg.ValidName(name) || !pubpkg.ValidVersion(version) || !i.CanWrite() {
		respondErr(w, store.ErrNotFound)
		return
	}
	if _, err := s.DB.ArtifactForPublication(r.Context(), i, repo.Name, pubpkg.ArchivePath(name, version)); err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.writePubJSON(w, r, http.StatusOK, map[string]any{"success": map[string]string{"message": "Published " + name + " " + version + "."}})
}

// pubGroupProxy selects the proxy member that answers for a package name no
// hosted member owns: the first, in member order or as the namespace owner
// names it, whose source lists the name. A proxy that cannot answer fails
// the request instead of passing the name to a later member. It writes the
// response when it selects none.
func (s *Server) pubGroupProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, name string) (store.Repository, bool) {
	proxies, err := s.DB.PubGroupProxies(r.Context(), i, group.Name, name, group.SourceRevision)
	if err == nil {
		err = store.ErrNotFound
	}
	for _, proxy := range proxies {
		if _, err = s.resolveProxy(r.Context(), i, proxy, store.PubProxyCatalogPath(name), forceRefresh(r)); err == nil {
			return proxy, true
		}
		if !errors.Is(err, store.ErrNotFound) {
			break
		}
	}
	respondErr(w, err)
	return store.Repository{}, false
}
