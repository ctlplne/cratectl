// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/conanpkg"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// conanProxyLatestTries bounds how many listed revisions latest fills before
// it gives up.
const conanProxyLatestTries = 4

// conanProxyCatalogBytes bounds one upstream revision or file list.
const conanProxyCatalogBytes = 8 << 20

type conanProxyContextKey struct{}

// conanProxyPlan carries the cached files a manifest fill binds.
type conanProxyPlan struct {
	files map[string]store.Artifact
}

// conanProxy serves a read-only Conan proxy (ADR 0101). Revision lists come
// from the remote's catalogs under current policy; a revision is filled like
// an upload, its files first and its manifest last, and is then served from
// the cached files exactly as a hosted repository serves its own.
func (s *Server) conanProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, ref conanpkg.Reference, route []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "conan_proxy_read_only", "A Conan proxy is read-only; upload to a hosted repository.")
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	if l, ok := conanFileRoute(ref, route); ok {
		at := l
		at.File = ""
		if err := s.conanProxyFill(ctx, i, repo, at, force); err != nil {
			respondErr(w, err)
			return
		}
		s.conanFile(w, r, i, repo, l)
		return
	}
	revision := func(index int) (string, bool) {
		return route[index], conanpkg.ValidRevision(route[index])
	}
	switch {
	case len(route) == 1 && (route[0] == "latest" || route[0] == "revisions"):
		s.conanProxyRevisions(w, r, i, repo, conanpkg.Location{Reference: ref}, route[0] == "latest", force)
	case len(route) == 1 && route[0] == "search":
		index, err := s.conanReference(ctx, i, repo, ref)
		if err != nil {
			respondErr(w, err)
			return
		}
		latest := conanNewest(index.recipes)
		if latest == nil {
			respondErr(w, store.ErrNotFound)
			return
		}
		s.conanPackageSearch(w, r, i, index, latest.id)
	case len(route) == 3 && route[0] == "revisions" && (route[2] == "files" || route[2] == "search"):
		rrev, ok := revision(1)
		if !ok {
			respondErr(w, store.ErrNotFound)
			return
		}
		if route[2] == "files" {
			if err := s.conanProxyFill(ctx, i, repo, conanpkg.Location{Reference: ref, Revision: rrev}, force); err != nil {
				respondErr(w, err)
				return
			}
		}
		index, err := s.conanReference(ctx, i, repo, ref)
		if err == nil && index.recipes[rrev] == nil {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		if route[2] == "files" {
			conanFiles(w, index.recipes[rrev])
			return
		}
		s.conanPackageSearch(w, r, i, index, rrev)
	case len(route) == 5 && route[0] == "revisions" && route[2] == "packages" && (route[4] == "latest" || route[4] == "revisions"):
		rrev, ok := revision(1)
		if !ok || !conanpkg.ValidPackageID(route[3]) {
			respondErr(w, store.ErrNotFound)
			return
		}
		at := conanpkg.Location{Reference: ref, Revision: rrev}
		if err := s.conanProxyFill(ctx, i, repo, at, force); err != nil {
			respondErr(w, err)
			return
		}
		at.PackageID = route[3]
		s.conanProxyRevisions(w, r, i, repo, at, route[4] == "latest", force)
	case len(route) == 7 && route[0] == "revisions" && route[2] == "packages" && route[4] == "revisions" && route[6] == "files":
		rrev, ok := revision(1)
		prev, valid := revision(5)
		if !ok || !valid || !conanpkg.ValidPackageID(route[3]) {
			respondErr(w, store.ErrNotFound)
			return
		}
		if err := s.conanProxyFill(ctx, i, repo, conanpkg.Location{Reference: ref, Revision: rrev, PackageID: route[3], PackageRevision: prev}, force); err != nil {
			respondErr(w, err)
			return
		}
		index, err := s.conanReference(ctx, i, repo, ref)
		if err != nil {
			respondErr(w, err)
			return
		}
		conanFiles(w, index.packages[rrev][route[3]][prev])
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// conanProxyRevisions answers revisions or latest for a recipe (at holds the
// reference) or a package (at adds the recipe revision and package ID) from
// the remote's list under current policy. latest fills the newest listed
// revisions in turn and answers the first that is complete and visible.
func (s *Server) conanProxyRevisions(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, at conanpkg.Location, latest, force bool) {
	ctx := r.Context()
	catalog, err := s.resolveProxy(ctx, i, repo, store.ConanProxyCatalogPath(at), force)
	if err != nil {
		respondErr(w, err)
		return
	}
	listed, err := store.DecodeConanProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		respondErr(w, err)
		return
	}
	visible, err := s.DB.ConanProxyVisible(ctx, i, repo, at, listed.Revisions, s.NativeVersionLimit)
	if err == nil && len(visible) == 0 {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	entry := func(rev store.ConanProxyRevision) map[string]string {
		return map[string]string{"revision": rev.ID, "time": rev.Time.UTC().Format(conanTimeLayout)}
	}
	if !latest {
		out := make([]map[string]string, 0, len(visible))
		for _, rev := range visible {
			out = append(out, entry(rev))
		}
		writeJSON(w, http.StatusOK, map[string]any{"revisions": out})
		return
	}
	err = store.ErrNotFound
	for _, rev := range visible[:min(len(visible), conanProxyLatestTries)] {
		target := at
		if at.PackageID == "" {
			target.Revision = rev.ID
		} else {
			target.PackageRevision = rev.ID
		}
		if err = s.conanProxyFill(ctx, i, repo, target, force); err != nil {
			continue
		}
		index, readErr := s.conanReference(ctx, i, repo, at.Reference)
		if readErr != nil {
			err = readErr
			continue
		}
		complete := index.recipes[rev.ID] != nil
		if at.PackageID != "" {
			complete = index.packages[at.Revision][at.PackageID][rev.ID] != nil
		}
		if complete {
			writeJSON(w, http.StatusOK, entry(rev))
			return
		}
		err = store.ErrNotFound
	}
	respondErr(w, err)
}

// conanProxyFill fills one recipe revision (at holds the reference and
// revision) or package revision (at adds the package ID and revision) as a
// client uploads it: the listed files first, the manifest last, bound to the
// cached files. A package revision fills its recipe revision first. A file
// that policy withholds from the caller is still cached and bound; serving
// applies policy afterwards.
func (s *Server) conanProxyFill(ctx context.Context, i store.Identity, repo store.Repository, at conanpkg.Location, force bool) error {
	if at.PackageID != "" {
		recipe := at
		recipe.PackageID, recipe.PackageRevision = "", ""
		if err := s.conanProxyFill(ctx, i, repo, recipe, force); err != nil {
			return err
		}
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.ConanProxyCatalogPath(at), force)
	if err != nil {
		return err
	}
	listed, err := store.DecodeConanProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		return err
	}
	fill := func(ctx context.Context, name string) (store.Artifact, error) {
		l := at
		l.File = name
		p := conanFilePath(l)
		if _, err := s.resolveProxy(ctx, i, repo, p, force); err != nil && !errors.Is(err, store.ErrDenied) {
			return store.Artifact{}, err
		}
		return s.DB.ConanProxyCached(ctx, i, repo.Name, p)
	}
	plan := &conanProxyPlan{files: map[string]store.Artifact{}}
	for _, name := range listed.Files {
		if name == conanpkg.ManifestFile {
			continue
		}
		a, err := fill(ctx, name)
		if conanpkg.IsMetadata(name) {
			// Metadata sits outside the manifest: a metadata file the remote
			// lists but cannot serve is left out rather than withholding the
			// revision. A client verifying signatures then fails on its own.
			if err != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if err != nil {
			return err
		}
		plan.files[name] = a
	}
	_, err = fill(context.WithValue(ctx, conanProxyContextKey{}, plan), conanpkg.ManifestFile)
	return err
}

func (s *Server) fillConanProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, conanUploadTimeout)
	defer cancel()
	result := s.fetchConanProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// conanRemotePath is the remote's REST path of a catalog or revision file.
func conanRemotePath(l conanpkg.Location, kind store.ConanProxyCatalogKind) string {
	ref := l.Reference
	p := "v2/conans/" + ref.Name + "/" + ref.Version + "/" + ref.User + "/" + ref.Channel + "/revisions"
	if kind == store.ConanRecipeRevisions {
		return p
	}
	p += "/" + l.Revision
	if l.PackageID != "" {
		p += "/packages/" + l.PackageID + "/revisions"
		if kind == store.ConanPackageRevisions {
			return p
		}
		p += "/" + l.PackageRevision
	}
	p += "/files"
	if l.File != "" {
		p += "/" + l.File
	}
	return p
}

func (s *Server) fetchConanProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	l, kind, catalog := store.ParseConanProxyCatalogPath(lease.Path)
	pattern, ignoreCase, search := store.ParseConanProxySearchPath(lease.Path)
	var remote string
	var query url.Values
	if search {
		catalog, kind, remote, query = true, store.ConanSearchResults, "v2/conans/search", url.Values{"q": {pattern}}
		if !ignoreCase {
			query.Set("ignorecase", "False")
		}
	} else if catalog {
		remote = conanRemotePath(l, kind)
	} else {
		var ok bool
		if l, ok = conanpkg.ParsePath(lease.Path); !ok {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		kind = store.ConanRecipeFiles
		if l.PackageID != "" {
			kind = store.ConanPackageFiles
		}
		remote = conanRemotePath(l, kind)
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
	validators := http.Header{"If-None-Match": {lease.ETag}, "If-Modified-Since": {lease.Modified}}
	var response *http.Response
	if search {
		response, err = endpoint.GetQuery(ctx, remote, query)
	} else {
		response, err = endpoint.Get(ctx, remote, validators)
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode}
	switch response.StatusCode {
	case http.StatusOK, http.StatusNotModified:
		result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, response.StatusCode)
		if err != nil {
			result.Failure = "upstream_cache_policy_failure"
			return result
		}
		if !cargoIdentityEncoding(response) {
			result.Failure = "unexpected_upstream_encoding"
			return result
		}
		result.ETag, result.Modified = response.Header.Get("ETag"), response.Header.Get("Last-Modified")
		if len(result.ETag) > 1024 || len(result.Modified) > 128 {
			result.Failure = "upstream_header_limit"
			return result
		}
		if response.StatusCode == http.StatusNotModified {
			return result
		}
		if catalog {
			result.Failure = s.stageConanProxyCatalog(ctx, i, kind, response.Body, &result)
		} else {
			result.Failure = s.stageConanProxyFile(ctx, i, repo, lease, l, response, &result)
		}
	case http.StatusNotFound:
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, response.StatusCode)
	default:
		result.Failure = "upstream_rejected_request"
		if response.StatusCode >= 500 {
			result.Failure = "transient_upstream_failure"
		}
	}
	return result
}

// conanProxySearch answers a search with the remote's references for the
// pattern, cached as a catalog under the proxy's cache policy.
func (s *Server) conanProxySearch(ctx context.Context, i store.Identity, repo store.Repository, pattern string, ignoreCase, force bool) ([]string, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, store.ConanProxySearchPath(pattern, ignoreCase), force)
	if err != nil {
		return nil, err
	}
	catalog, err := store.DecodeConanProxyCatalog(resolved.artifact, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	return catalog.Results, nil
}

// stageConanProxyCatalog keeps the well-formed entries of a remote revision
// or file list.
func (s *Server) stageConanProxyCatalog(ctx context.Context, i store.Identity, kind store.ConanProxyCatalogKind, input io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(conanProxyCatalogBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	var c store.ConanProxyCatalog
	switch kind {
	case store.ConanSearchResults:
		var remote struct {
			Results []string `json:"results"`
		}
		if json.Unmarshal(raw, &remote) != nil {
			return "upstream_metadata_invalid"
		}
		seen := map[string]bool{}
		for _, result := range remote.Results {
			ref, ok := conanpkg.ParseReferenceString(result)
			if !ok || seen[ref.String()] {
				continue
			}
			if len(c.Results) == store.MaxConanProxySearchResults {
				return "upstream_metadata_budget"
			}
			seen[ref.String()] = true
			c.Results = append(c.Results, ref.String())
		}
		slices.Sort(c.Results)
	case store.ConanRecipeRevisions, store.ConanPackageRevisions:
		var remote struct {
			Revisions []struct {
				Revision string `json:"revision"`
				Time     string `json:"time"`
			} `json:"revisions"`
		}
		if json.Unmarshal(raw, &remote) != nil {
			return "upstream_metadata_invalid"
		}
		seen := map[string]bool{}
		for _, rev := range remote.Revisions {
			at, err := time.Parse(time.RFC3339Nano, rev.Time)
			if err != nil || !conanpkg.ValidRevision(rev.Revision) || seen[rev.Revision] {
				continue
			}
			if len(c.Revisions) == s.NativeVersionLimit {
				return "upstream_metadata_budget"
			}
			seen[rev.Revision] = true
			c.Revisions = append(c.Revisions, store.ConanProxyRevision{ID: rev.Revision, Time: at.UTC()})
		}
	default:
		var remote struct {
			Files map[string]any `json:"files"`
		}
		if json.Unmarshal(raw, &remote) != nil {
			return "upstream_metadata_invalid"
		}
		allowed := conanpkg.RecipeFiles
		if kind == store.ConanPackageFiles {
			allowed = conanpkg.PackageFiles
		}
		metadata := 0
		for name := range remote.Files {
			switch {
			case slices.Contains(allowed, name):
				c.Files = append(c.Files, name)
			case conanpkg.IsMetadata(name):
				// The remote's metadata files, such as the signatures its
				// publisher's signing plugin wrote, come with the revision.
				if metadata++; metadata > store.MaxConanProxyMetadataFiles {
					return "upstream_metadata_budget"
				}
				c.Files = append(c.Files, name)
			}
		}
		slices.Sort(c.Files)
		if !slices.Contains(c.Files, conanpkg.ManifestFile) {
			return "upstream_metadata_invalid"
		}
	}
	metadata, err := json.Marshal(c, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, strings.NewReader(string(metadata)), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.ConanProxyCatalogMedia, metadata
	return ""
}

// stageConanProxyFile stores one revision file and inspects it with the
// upload rules. A file a cached manifest bound must come back with the same
// bytes. A manifest must hash to its revision and verify against the files
// the fill cached before it.
func (s *Server) stageConanProxyFile(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, l conanpkg.Location, response *http.Response, result *store.RetrievalResult) string {
	limit := conanpkg.MaxTextBytes
	if conanArchive(l.File) {
		limit = conanpkg.MaxArchiveBytes
	} else if conanpkg.IsMetadata(l.File) {
		limit = conanpkg.MaxMetadataBytes
	}
	if response.ContentLength > limit {
		return "upstream_archive_budget"
	}
	expected, err := s.DB.ConanProxyPinned(ctx, i, repo.Name, lease.Path)
	if err != nil {
		return "upstream_conan_binding_changed"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), expected, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		if expected != "" {
			return "upstream_conan_binding_changed"
		}
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > limit {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	metadata := store.ConanFile{Validated: true}
	if conanArchive(l.File) {
		if _, err := conanpkg.InspectArchive(ctx, file, object.Size); err != nil {
			return "upstream_archive_invalid"
		}
	} else if !conanpkg.IsMetadata(l.File) {
		body, err := io.ReadAll(io.LimitReader(file, limit))
		if err != nil {
			return "upstream_transfer_failure"
		}
		if !conanpkg.ValidText(body) || l.File == conanpkg.InfoFile && !conanpkg.InfoMatchesPackageID(body, l.PackageID) {
			return "upstream_metadata_invalid"
		}
		if l.File == conanpkg.ManifestFile {
			plan, _ := ctx.Value(conanProxyContextKey{}).(*conanProxyPlan)
			if plan == nil {
				return "upstream_conan_binding_changed"
			}
			metadata.Revision, err = s.conanVerify(ctx, i.Tenant, l, body, func(name string) (store.Artifact, bool, error) {
				a, ok := plan.files[name]
				return a, ok, nil
			})
			if err != nil {
				return "upstream_integrity_failure"
			}
		}
	}
	encoded, err := json.Marshal(metadata, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.ConanMedia(l.File), encoded
	return ""
}
