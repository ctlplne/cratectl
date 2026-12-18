// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/conanpkg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	conanUploadTimeout = 10 * time.Minute
	conanCapabilities  = "revisions"
	conanTimeLayout    = "2006-01-02T15:04:05.000000+00:00"
)

// conanRevision is one complete revision: its manifest and every file the
// manifest was verified against are stored and consumable.
type conanRevision struct {
	id    string
	time  time.Time
	files map[string]store.ConanEntry
}

// conanReference indexes the complete revisions of one reference.
type conanReference struct {
	recipes  map[string]*conanRevision
	packages map[string]map[string]map[string]*conanRevision
}

func conanFilePath(l conanpkg.Location) string {
	if l.PackageID != "" {
		return conanpkg.PackagePath(l.Reference, l.Revision, l.PackageID, l.PackageRevision, l.File)
	}
	return conanpkg.RecipePath(l.Reference, l.Revision, l.File)
}

func conanArchive(file string) bool { return store.ConanMedia(file) == store.ConanArchiveMedia }

// conan serves the Conan 2 REST API of a hosted repository, proxy or group at
// /conan/REPOSITORY: revision listings, file downloads, package search and,
// for a hosted repository, uploads by conan upload. A revision becomes
// visible only when its manifest verifies against every stored file of the
// revision. A proxy fills revisions from its remote (ADR 0101); a group serves
// each recipe name from the member that owns it.
func (s *Server) conan(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" && repo.Mode != "group" && repo.Mode != "proxy" {
		respondErr(w, store.ErrNotFound)
		return
	}
	if r.Method == http.MethodDelete {
		s.conanRemove(w, r, i, repo, p)
		return
	}
	switch p {
	case "v1/ping":
		if conanRead(w, r) {
			w.Header().Set("X-Conan-Server-Capabilities", conanCapabilities)
			w.WriteHeader(http.StatusOK)
		}
		return
	case "v1/users/authenticate", "v2/users/authenticate":
		// The client exchanges its Basic credential for a bearer token; the
		// tenant service token already is one. Conan 1 logs in through v1
		// even when it then uses the revision (v2) API.
		if token, err := requestCredential(r); conanRead(w, r) && err == nil {
			conanText(w, r, token)
		}
		return
	case "v2/users/check_credentials":
		if conanRead(w, r) {
			conanText(w, r, i.Actor)
		}
		return
	case "v2/conans/search":
		if conanRead(w, r) {
			s.conanSearch(w, r, i, repo)
		}
		return
	}
	rest, ok := strings.CutPrefix(p, "v2/conans/")
	parts := strings.Split(rest, "/")
	if !ok || len(parts) < 5 {
		respondErr(w, store.ErrNotFound)
		return
	}
	ref, ok := conanpkg.ParseReference(parts[0], parts[1], parts[2], parts[3])
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	route := parts[4:]
	if repo.Mode == "proxy" {
		s.conanProxy(w, r, i, repo, ref, route)
		return
	}
	if repo.Mode == "group" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && s.conanGroupFromProxy(w, r, i, repo, ref, route) {
		return
	}
	if l, ok := conanFileRoute(ref, route); ok {
		switch r.Method {
		case http.MethodPut:
			if repo.Mode == "group" {
				w.Header().Set("Allow", "GET, HEAD")
				fail(w, 405, "conan_group_read_only", "A Conan group is read-only; upload to a hosted member.")
				return
			}
			s.conanUpload(w, r, i, repo, l)
		case http.MethodGet, http.MethodHead:
			s.conanFile(w, r, i, repo, l)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT")
			fail(w, 405, "method_not_allowed", "Read revision files with GET; upload them with conan upload.")
		}
		return
	}
	if !conanRead(w, r) {
		return
	}
	index, err := s.conanReference(r.Context(), i, repo, ref)
	if err != nil {
		respondErr(w, err)
		return
	}
	switch {
	case len(route) == 1 && route[0] == "latest":
		conanLatest(w, index.recipes)
	case len(route) == 1 && route[0] == "revisions":
		conanRevisions(w, index.recipes)
	case len(route) == 1 && route[0] == "search":
		latest := conanNewest(index.recipes)
		if latest == nil {
			respondErr(w, store.ErrNotFound)
			return
		}
		s.conanPackageSearch(w, r, i, index, latest.id)
	case len(route) == 3 && route[0] == "revisions" && route[2] == "files":
		conanFiles(w, index.recipes[route[1]])
	case len(route) == 3 && route[0] == "revisions" && route[2] == "search":
		if index.recipes[route[1]] == nil {
			respondErr(w, store.ErrNotFound)
			return
		}
		s.conanPackageSearch(w, r, i, index, route[1])
	case len(route) == 5 && route[0] == "revisions" && route[2] == "packages" && route[4] == "latest":
		conanLatest(w, index.packages[route[1]][route[3]])
	case len(route) == 5 && route[0] == "revisions" && route[2] == "packages" && route[4] == "revisions":
		conanRevisions(w, index.packages[route[1]][route[3]])
	case len(route) == 7 && route[0] == "revisions" && route[2] == "packages" && route[4] == "revisions" && route[6] == "files":
		conanFiles(w, index.packages[route[1]][route[3]][route[5]])
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// conanRemove answers conan remove. A writer's DELETE of a reference, a
// recipe revision, its packages, one package or one package revision
// withdraws those files of a hosted repository through the artifact
// lifecycle: each is soft-deleted, journaled and restorable within
// retention, and a held file refuses the removal.
func (s *Server) conanRemove(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode != "hosted" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "conan_read_only", "A Conan group or proxy is read-only; remove from a hosted repository.")
		return
	}
	rest, ok := strings.CutPrefix(p, "v2/conans/")
	parts := strings.Split(rest, "/")
	if !ok || len(parts) < 4 {
		respondErr(w, store.ErrNotFound)
		return
	}
	ref, ok := conanpkg.ParseReference(parts[0], parts[1], parts[2], parts[3])
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	prefix, ok := conanRemovePrefix(ref, parts[4:])
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	if _, err := s.DB.RemoveConanFiles(r.Context(), i, repo.Name, prefix); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// conanRemovePrefix is the stored prefix a conan remove route names.
func conanRemovePrefix(ref conanpkg.Reference, route []string) (string, bool) {
	revision := func(index int) bool { return len(route) > index && conanpkg.ValidRevision(route[index]) }
	switch {
	case len(route) == 0:
		return ref.Prefix(), true
	case len(route) == 2 && route[0] == "revisions" && revision(1):
		return ref.Prefix() + route[1] + "/", true
	case len(route) == 3 && route[0] == "revisions" && revision(1) && route[2] == "packages":
		return ref.Prefix() + route[1] + "/package/", true
	case len(route) == 4 && route[0] == "revisions" && revision(1) && route[2] == "packages" && conanpkg.ValidPackageID(route[3]):
		return ref.Prefix() + route[1] + "/package/" + route[3] + "/", true
	case len(route) == 6 && route[0] == "revisions" && revision(1) && route[2] == "packages" && conanpkg.ValidPackageID(route[3]) &&
		route[4] == "revisions" && revision(5):
		return ref.Prefix() + route[1] + "/package/" + route[3] + "/" + route[5] + "/", true
	}
	return "", false
}

// conanFileRoute recognizes .../revisions/RREV/files/NAME and
// .../revisions/RREV/packages/PKGID/revisions/PREV/files/NAME, where NAME may
// be a metadata file's path (metadata/...).
func conanFileRoute(ref conanpkg.Reference, route []string) (conanpkg.Location, bool) {
	var l conanpkg.Location
	switch {
	case len(route) >= 4 && route[0] == "revisions" && route[2] == "files" && (len(route) == 4 || route[3]+"/" == conanpkg.MetadataPrefix):
		l = conanpkg.Location{Reference: ref, Revision: route[1], File: strings.Join(route[3:], "/")}
	case len(route) >= 8 && route[0] == "revisions" && route[2] == "packages" && route[4] == "revisions" && route[6] == "files" &&
		(len(route) == 8 || route[7]+"/" == conanpkg.MetadataPrefix):
		l = conanpkg.Location{Reference: ref, Revision: route[1], PackageID: route[3], PackageRevision: route[5], File: strings.Join(route[7:], "/")}
	default:
		return l, false
	}
	parsed, ok := conanpkg.ParsePath(conanFilePath(l))
	return parsed, ok && parsed == l
}

func conanRead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Use GET for this Conan endpoint.")
		return false
	}
	return true
}

func conanText(w http.ResponseWriter, r *http.Request, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, text)
	}
}

// conanReference reads one reference's consumable files in a single snapshot
// and keeps only complete revisions. Package revisions are listed only under a
// complete recipe revision.
func (s *Server) conanReference(ctx context.Context, i store.Identity, repo store.Repository, ref conanpkg.Reference) (conanReference, error) {
	entries, err := s.conanEntries(ctx, i, repo, ref.Prefix())
	if err != nil {
		return conanReference{}, err
	}
	index := conanIndex(entries)[ref]
	if index == nil || len(index.recipes) == 0 {
		return conanReference{}, store.ErrNotFound
	}
	return *index, nil
}

// conanEntries lists the consumable files under a stored path prefix: a
// hosted repository's own, or in a group each recipe name's owner's.
func (s *Server) conanEntries(ctx context.Context, i store.Identity, repo store.Repository, prefix string) ([]store.ConanEntry, error) {
	if repo.Mode == "group" {
		return s.DB.ConanGroupFiles(ctx, i, repo.Name, prefix, repo.SourceRevision, s.NativeVersionLimit)
	}
	return s.DB.ConanFiles(ctx, i, repo.Name, prefix, s.NativeVersionLimit)
}

func conanIndex(entries []store.ConanEntry) map[conanpkg.Reference]*conanReference {
	type key struct {
		ref                       conanpkg.Reference
		revision, pkg, pkgRevison string
	}
	groups := map[key]map[string]store.ConanEntry{}
	for _, e := range entries {
		k := key{e.Location.Reference, e.Location.Revision, e.Location.PackageID, e.Location.PackageRevision}
		if groups[k] == nil {
			groups[k] = map[string]store.ConanEntry{}
		}
		groups[k][e.Location.File] = e
	}
	complete := func(files map[string]store.ConanEntry, id string) *conanRevision {
		manifest, ok := files[conanpkg.ManifestFile]
		if !ok {
			return nil
		}
		bound := map[string]store.ConanEntry{conanpkg.ManifestFile: manifest}
		for name, digest := range manifest.File.Revision {
			if f, ok := files[name]; !ok || f.Digest != digest {
				return nil
			}
			bound[name] = files[name]
		}
		// Metadata files sit outside the manifest and come with the
		// complete revision they were uploaded to.
		for name, f := range files {
			if conanpkg.IsMetadata(name) {
				bound[name] = f
			}
		}
		return &conanRevision{id: id, time: manifest.Created, files: bound}
	}
	out := map[conanpkg.Reference]*conanReference{}
	for k, files := range groups {
		if k.pkg != "" {
			continue
		}
		if rev := complete(files, k.revision); rev != nil {
			if out[k.ref] == nil {
				out[k.ref] = &conanReference{recipes: map[string]*conanRevision{}, packages: map[string]map[string]map[string]*conanRevision{}}
			}
			out[k.ref].recipes[k.revision] = rev
		}
	}
	for k, files := range groups {
		index := out[k.ref]
		if k.pkg == "" || index == nil || index.recipes[k.revision] == nil {
			continue
		}
		if rev := complete(files, k.pkgRevison); rev != nil {
			if index.packages[k.revision] == nil {
				index.packages[k.revision] = map[string]map[string]*conanRevision{}
			}
			if index.packages[k.revision][k.pkg] == nil {
				index.packages[k.revision][k.pkg] = map[string]*conanRevision{}
			}
			index.packages[k.revision][k.pkg][k.pkgRevison] = rev
		}
	}
	return out
}

// conanOrdered lists revisions newest first, as the client expects.
func conanOrdered(revisions map[string]*conanRevision) []*conanRevision {
	out := make([]*conanRevision, 0, len(revisions))
	for _, rev := range revisions {
		out = append(out, rev)
	}
	slices.SortFunc(out, func(a, b *conanRevision) int {
		if c := b.time.Compare(a.time); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	return out
}

func conanNewest(revisions map[string]*conanRevision) *conanRevision {
	if ordered := conanOrdered(revisions); len(ordered) > 0 {
		return ordered[0]
	}
	return nil
}

func conanRevisionJSON(rev *conanRevision) map[string]string {
	return map[string]string{"revision": rev.id, "time": rev.time.UTC().Format(conanTimeLayout)}
}

func conanLatest(w http.ResponseWriter, revisions map[string]*conanRevision) {
	latest := conanNewest(revisions)
	if latest == nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusOK, conanRevisionJSON(latest))
}

func conanRevisions(w http.ResponseWriter, revisions map[string]*conanRevision) {
	ordered := conanOrdered(revisions)
	if len(ordered) == 0 {
		respondErr(w, store.ErrNotFound)
		return
	}
	out := make([]map[string]string, 0, len(ordered))
	for _, rev := range ordered {
		out = append(out, conanRevisionJSON(rev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": out})
}

func conanFiles(w http.ResponseWriter, rev *conanRevision) {
	if rev == nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	files := map[string]map[string]any{}
	for name := range rev.files {
		files[name] = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

// conanFile serves one file of a complete revision through the common read
// path.
func (s *Server) conanFile(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, l conanpkg.Location) {
	index, err := s.conanReference(r.Context(), i, repo, l.Reference)
	if err != nil {
		respondErr(w, err)
		return
	}
	rev := index.recipes[l.Revision]
	if l.PackageID != "" {
		rev = index.packages[l.Revision][l.PackageID][l.PackageRevision]
	}
	if rev == nil {
		respondErr(w, store.ErrNotFound)
		return
	}
	entry, ok := rev.files[l.File]
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.conanResolve(r.Context(), i, repo, conanFilePath(l))
	if err == nil {
		_, _, err = store.ValidateConanArtifact(resolved.artifact)
	}
	if err == nil && resolved.artifact.Digest != entry.Digest {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

// conanGroupVia carries the group a proxy member serves a request through.
type conanGroupVia struct{}

// conanGroupFromProxy answers a group's request for a recipe that no hosted
// member holds from the first proxy member whose remote lists it, through
// the group. It reports whether it answered.
func (s *Server) conanGroupFromProxy(w http.ResponseWriter, r *http.Request, i store.Identity, group store.Repository, ref conanpkg.Reference, route []string) bool {
	ctx := r.Context()
	owned, proxies, err := s.DB.ConanGroupRoute(ctx, i, group.Name, ref.Name, group.SourceRevision)
	if err != nil {
		respondErr(w, err)
		return true
	}
	if owned {
		return false
	}
	for _, proxy := range proxies {
		_, err := s.resolveProxy(ctx, i, proxy, store.ConanProxyCatalogPath(conanpkg.Location{Reference: ref}), forceRefresh(r))
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		s.conanProxy(w, r.WithContext(context.WithValue(ctx, conanGroupVia{}, group)), i, proxy, ref, route)
		return true
	}
	return false
}

// conanResolve resolves one stored revision file for download. In a group
// the owner's file is admitted again with the group's revision, so group and
// member policy and grants are rechecked on download; a proxy member serving
// through a group adds the group's policy the same way.
func (s *Server) conanResolve(ctx context.Context, i store.Identity, repo store.Repository, path string) (resolvedArtifact, error) {
	if via, ok := ctx.Value(conanGroupVia{}).(store.Repository); ok && repo.Mode == "proxy" {
		resolved, err := s.resolve(ctx, i, repo, path, false)
		resolved.groups, resolved.groupRevisions = []string{via.Name}, map[string]int64{via.Name: via.SourceRevision}
		return resolved, err
	}
	if repo.Mode == "group" {
		artifact, source, err := s.DB.ConanGroupArtifact(ctx, i, repo.Name, path, repo.SourceRevision)
		return resolvedArtifact{artifact: artifact, source: source, groups: []string{repo.Name},
			groupRevisions: map[string]int64{repo.Name: repo.SourceRevision}}, err
	}
	return s.resolve(ctx, i, repo, path, false)
}

// conanPackageSearch answers the package listing of one recipe revision with
// the conaninfo.txt of each package's newest complete revision.
func (s *Server) conanPackageSearch(w http.ResponseWriter, r *http.Request, i store.Identity, index conanReference, recipe string) {
	out := map[string]map[string]string{}
	budget := s.NativeMetadataBytes
	for _, id := range slices.Sorted(maps.Keys(index.packages[recipe])) {
		latest := conanNewest(index.packages[recipe][id])
		info := latest.files[conanpkg.InfoFile]
		if budget -= info.Size; budget < 0 {
			respondErr(w, store.ErrMetadataLimit)
			return
		}
		body, err := s.readSmallArtifact(r.Context(), i.Tenant, store.Artifact{Digest: info.Digest, Size: info.Size}, int(conanpkg.MaxTextBytes))
		if err != nil {
			respondErr(w, err)
			return
		}
		out[id] = map[string]string{"content": string(body)}
	}
	writeJSON(w, http.StatusOK, out)
}

// conanSearch lists references with a complete revision whose
// name/version[@user/channel] matches the client's glob.
func (s *Server) conanSearch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository) {
	query := r.URL.Query()
	pattern := query.Get("q")
	if pattern == "" {
		pattern = "*"
	}
	ignoreCase := query.Get("ignorecase") != "False"
	if len(pattern) > 256 {
		fail(w, 400, "invalid_conan_search", "Search with a pattern of at most 256 characters.")
		return
	}
	prefix := conanpkg.Directory
	if literal := pattern[:strings.IndexAny(pattern+"*", "*?[")]; strings.Contains(literal, "/") {
		name, _, _ := strings.Cut(literal, "/")
		if ref, ok := conanpkg.ParseReference(strings.ToLower(name), "0", "_", "_"); ok {
			prefix = conanpkg.Directory + ref.Name + "/"
		}
	}
	results := []string{}
	match := func(entries []store.ConanEntry) {
		for ref := range conanIndex(entries) {
			short := ref.Name + "/" + ref.Version
			full := short
			if ref.User != "_" || ref.Channel != "_" {
				full += "@" + ref.User + "/" + ref.Channel
			}
			for _, candidate := range []string{ref.Name, short, full} {
				if conanGlob(pattern, candidate, ignoreCase) {
					results = append(results, ref.String())
					break
				}
			}
		}
	}
	if repo.Mode == "group" {
		entries, err := s.conanEntries(r.Context(), i, repo, prefix)
		if err != nil {
			respondErr(w, err)
			return
		}
		match(entries)
	} else if err := s.conanSearchPages(r.Context(), i, repo, prefix, match); err != nil {
		respondErr(w, err)
		return
	}
	if repo.Mode == "proxy" {
		// The remote's own answer names recipes not cached yet. A remote that
		// cannot answer leaves the cached recipes.
		remote, err := s.conanProxySearch(r.Context(), i, repo, pattern, ignoreCase, forceRefresh(r))
		if err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, errUpstream) {
			respondErr(w, err)
			return
		}
		results = append(results, remote...)
	}
	slices.Sort(results)
	results = slices.Compact(results)
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// conanSearchPages feeds match every reference's recipe files in path order,
// one page at a time, so search covers a repository with more files than one
// native listing allows. A reference whose files continue on the next page is
// held back until they are all read.
func (s *Server) conanSearchPages(ctx context.Context, i store.Identity, repo store.Repository, prefix string, match func([]store.ConanEntry)) error {
	after := ""
	var pending []store.ConanEntry
	for pages := 0; ; pages++ {
		if pages > 10000 {
			return store.ErrMetadataLimit
		}
		page, more, err := s.DB.ConanRecipePage(ctx, i, repo.Name, prefix, after, s.NativeVersionLimit)
		if err != nil {
			return err
		}
		entries := append(pending, page...)
		pending = nil
		if more && len(page) > 0 {
			last := page[len(page)-1].Location.Reference
			split := len(entries)
			for split > 0 && entries[split-1].Location.Reference == last {
				split--
			}
			entries, pending = entries[:split], append([]store.ConanEntry(nil), entries[split:]...)
			if len(pending) > 50000 {
				return store.ErrMetadataLimit
			}
			after = page[len(page)-1].Path
		}
		match(entries)
		if !more {
			return nil
		}
	}
}

// conanGlob matches fnmatch-style patterns: * matches any run, ? any one
// character, and everything else literally.
func conanGlob(pattern, text string, ignoreCase bool) bool {
	if ignoreCase {
		pattern, text = strings.ToLower(pattern), strings.ToLower(text)
	}
	p, t, star, mark := 0, 0, -1, 0
	for t < len(text) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == text[t]):
			p++
			t++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, t
			p++
		case star >= 0:
			p, mark = star+1, mark+1
			t = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// conanUpload stages one revision file, checks it, and commits it. Archives
// must be safe inert tar.gz files; a manifest is accepted only when its
// revision verifies against the stored conanfile.py or conaninfo.txt and
// archives, and then completes the revision.
func (s *Server) conanUpload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, l conanpkg.Location) {
	ctx, cancel := context.WithTimeout(r.Context(), conanUploadTimeout)
	defer cancel()
	limit := conanpkg.MaxTextBytes
	if conanArchive(l.File) {
		limit = conanpkg.MaxArchiveBytes
	} else if conanpkg.IsMetadata(l.File) {
		limit = conanpkg.MaxMetadataBytes
	}
	if r.ContentLength > limit {
		fail(w, 413, "conan_upload_budget", "Reduce the file within the Conan upload limit.")
		return
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(r.Body, limit+1), "", -1)
	if err == nil && object.Size > limit {
		err = blob.ErrLimit
	}
	if errors.Is(err, blob.ErrLimit) {
		fail(w, 413, "conan_upload_budget", "Reduce the file within the Conan upload limit.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	defer file.Close()
	sha1 := crypt.CompatibilityHash("sha1")
	if _, err = io.Copy(sha1, file); err != nil {
		respondErr(w, err)
		return
	}
	if want := r.Header.Get("X-Checksum-Sha1"); want != "" && !strings.EqualFold(want, hex.EncodeToString(sha1.Sum(nil))) {
		fail(w, 400, "conan_checksum_mismatch", "The uploaded bytes do not match X-Checksum-Sha1; upload the file again.")
		return
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		respondErr(w, err)
		return
	}
	metadata := store.ConanFile{Validated: true}
	switch {
	case conanpkg.IsMetadata(l.File):
		// A metadata file is stored as inert bytes: logs, SBOMs and the
		// signatures a client's signing plugin writes, verified by clients.
	case conanArchive(l.File):
		if _, err := conanpkg.InspectArchive(ctx, file, object.Size); err != nil {
			fail(w, 422, "invalid_conan_archive", "Upload a gzip tar of regular files, directories and contained relative symlinks, as conan upload writes.")
			return
		}
	default:
		body, err := io.ReadAll(io.LimitReader(file, limit))
		if err != nil {
			respondErr(w, err)
			return
		}
		if !conanpkg.ValidText(body) || l.File == conanpkg.InfoFile && !conanpkg.InfoMatchesPackageID(body, l.PackageID) {
			fail(w, 422, "invalid_conan_file", "Upload the UTF-8 text the client wrote; conaninfo.txt must hash to its package ID.")
			return
		}
		if l.File == conanpkg.ManifestFile {
			if metadata.Revision, err = s.conanVerifyRevision(ctx, i, repo, l, body); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					fail(w, 409, "conan_revision_incomplete", "Upload the revision's conanfile.py or conaninfo.txt and archives, and its recipe revision, before the manifest.")
				} else if errors.Is(err, conanpkg.ErrPackage) {
					fail(w, 422, "invalid_conan_revision", "The manifest must be canonical, hash to the revision in the URL and list exactly the uploaded files.")
				} else {
					respondErr(w, err)
				}
				return
			}
		}
	}
	data, err := json.Marshal(metadata)
	if err == nil {
		err = s.DB.PublishConanFile(ctx, i, repo.Name, store.Artifact{Path: conanFilePath(l), Digest: object.Digest, Size: object.Size, MediaType: store.ConanMedia(l.File), Metadata: data})
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, 409, "conan_revision_conflict", "This revision already holds different bytes for this file, or its files changed before the manifest committed. Use a new revision.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// conanVerifyRevision checks a manifest against the stored files of its
// revision and returns the digests it bound.
func (s *Server) conanVerifyRevision(ctx context.Context, i store.Identity, repo store.Repository, l conanpkg.Location, body []byte) (map[string]string, error) {
	if _, err := conanpkg.ParseManifest(body); err != nil {
		return nil, err
	}
	if l.PackageID != "" {
		recipe := l
		recipe.PackageID, recipe.PackageRevision, recipe.File = "", "", conanpkg.ManifestFile
		if _, err := s.DB.ArtifactForPublication(ctx, i, repo.Name, conanFilePath(recipe)); err != nil {
			return nil, err
		}
	}
	return s.conanVerify(ctx, i.Tenant, l, body, func(name string) (store.Artifact, bool, error) {
		at := l
		at.File = name
		a, err := s.DB.ArtifactForPublication(ctx, i, repo.Name, conanFilePath(at))
		if errors.Is(err, store.ErrNotFound) {
			return a, false, nil
		}
		return a, err == nil, err
	})
}

// conanVerify checks a manifest against the other files of its revision, as
// lookup finds them, and returns the digests it bound. A missing conanfile.py,
// conaninfo.txt or package archive is ErrNotFound.
func (s *Server) conanVerify(ctx context.Context, tenant string, l conanpkg.Location, body []byte, lookup func(name string) (store.Artifact, bool, error)) (map[string]string, error) {
	m, err := conanpkg.ParseManifest(body)
	if err != nil {
		return nil, err
	}
	bound := map[string]string{}
	sibling := func(name string, required bool) (store.Artifact, bool, error) {
		a, ok, err := lookup(name)
		if err != nil {
			return a, false, err
		}
		if !ok {
			if required {
				return a, false, store.ErrNotFound
			}
			return a, false, nil
		}
		bound[name] = a.Digest
		return a, true, nil
	}
	text := func(name string) ([]byte, error) {
		a, _, err := sibling(name, true)
		if err != nil {
			return nil, err
		}
		return s.readSmallArtifact(ctx, tenant, a, int(conanpkg.MaxTextBytes))
	}
	archive := func(name string, required bool) (*conanpkg.Archive, error) {
		a, ok, err := sibling(name, required)
		if err != nil || !ok {
			return nil, err
		}
		file, err := s.Blobs.OpenVerified(ctx, tenant, a.Digest, a.Size)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		inspected, err := conanpkg.InspectArchive(ctx, file, a.Size)
		if err != nil {
			return nil, conanpkg.ErrPackage
		}
		return &inspected, nil
	}
	if l.PackageID == "" {
		conanfile, err := text(conanpkg.RecipeFile)
		if err != nil {
			return nil, err
		}
		export, err := archive(conanpkg.ExportArchive, false)
		if err != nil {
			return nil, err
		}
		sources, err := archive(conanpkg.SourcesArchive, false)
		if err != nil {
			return nil, err
		}
		return bound, conanpkg.VerifyRecipe(l.Revision, m, conanfile, export, sources)
	}
	info, err := text(conanpkg.InfoFile)
	if err != nil {
		return nil, err
	}
	pkg, err := archive(conanpkg.PackageArchive, true)
	if err != nil {
		return nil, err
	}
	return bound, conanpkg.VerifyPackage(l.PackageRevision, m, info, pkg)
}
