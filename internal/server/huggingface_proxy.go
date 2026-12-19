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
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/hfhub"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// hfProxyPlan carries the catalog a file request admitted into its fill.
type hfProxyPlan struct {
	kind, id string
	catalog  store.HFProxyCatalog
}

type hfProxyContextKey struct{}

const (
	hfProxyPageLimit  = 20
	hfProxyFillWindow = 30 * time.Minute
)

// hfProxy serves a read-only Hub proxy (ADR 0110) from admitted revision
// catalogs and verified objects.
func (s *Server) hfProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		hfFail(w, 405, "method_not_allowed", "", "A Hugging Face proxy is read-only; publish to a hosted repository.")
		return
	}
	parts := strings.Split(p, "/")
	switch {
	case p == "api/whoami-v2":
		writeJSON(w, http.StatusOK, map[string]any{"type": "user", "name": i.Actor, "fullname": i.Actor, "orgs": []any{},
			"auth": map[string]any{"type": "access_token", "accessToken": map[string]string{"displayName": "cratectl tenant token", "role": "read"}}})
	case len(parts) >= 4 && parts[0] == "api" && (parts[1] == "models" || parts[1] == "datasets"):
		target, ok := hfRepoTarget(parts[1], parts[2], parts[3])
		if !ok {
			hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
			return
		}
		rest := parts[4:]
		switch {
		case len(rest) == 0:
			s.hfProxyInfo(w, r, i, repo, target, hfhub.Branch)
		case len(rest) == 2 && rest[0] == "revision":
			s.hfProxyInfo(w, r, i, repo, target, rest[1])
		case len(rest) >= 2 && rest[0] == "tree":
			s.hfProxyTree(w, r, i, repo, target, rest[1], strings.Join(rest[2:], "/"))
		default:
			fail(w, 405, "method_not_allowed", "A Hugging Face proxy serves repository info, trees and files.")
		}
	case p == "api/models" || p == "api/datasets":
		fail(w, 405, "method_not_allowed", "A Hugging Face proxy does not list repositories; name one.")
	default:
		plural := "models"
		if len(parts) > 0 && parts[0] == "datasets" {
			plural, parts = "datasets", parts[1:]
		}
		if len(parts) >= 5 && parts[2] == "resolve" {
			target, ok := hfRepoTarget(plural, parts[0], parts[1])
			if !ok {
				hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
				return
			}
			s.hfProxyResolve(w, r, i, repo, target, parts[3], strings.Join(parts[4:], "/"))
			return
		}
		fail(w, 404, "not_found", "Use HF_ENDPOINT="+s.url("/huggingface/"+repo.Name)+" with huggingface_hub.")
	}
}

// hfProxyCatalog admits the catalog of one requested revision and reads it.
func (s *Server) hfProxyCatalog(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) (store.HFProxyCatalog, resolvedArtifact, bool) {
	catalogPath, ok := store.HFProxyRevisionPath(target.kind, target.id, revision)
	if !ok {
		hfFail(w, 404, "not_found", "RevisionNotFound", "Name the main branch or a commit of this repository.")
		return store.HFProxyCatalog{}, resolvedArtifact{}, false
	}
	resolved, err := s.resolveProxy(r.Context(), i, repo, catalogPath, forceRefresh(r))
	if errors.Is(err, store.ErrNotFound) {
		hfFail(w, 404, "not_found", "RepoNotFound", "The upstream has no such repository or revision.")
		return store.HFProxyCatalog{}, resolvedArtifact{}, false
	}
	if err != nil {
		respondErr(w, err)
		return store.HFProxyCatalog{}, resolvedArtifact{}, false
	}
	catalog, err := s.readHFProxyCatalog(r.Context(), i, resolved.artifact)
	if err != nil {
		respondErr(w, err)
		return store.HFProxyCatalog{}, resolvedArtifact{}, false
	}
	return catalog, resolved, true
}

func (s *Server) readHFProxyCatalog(ctx context.Context, i store.Identity, a store.Artifact) (store.HFProxyCatalog, error) {
	if a.Size > store.HFProxyCatalogBytes {
		return store.HFProxyCatalog{}, store.ErrMetadataLimit
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, a.Digest, a.Size)
	if err != nil {
		return store.HFProxyCatalog{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, store.HFProxyCatalogBytes+1))
	if err != nil {
		return store.HFProxyCatalog{}, err
	}
	catalog, err := store.DecodeHFProxyCatalog(data)
	if err != nil {
		return store.HFProxyCatalog{}, store.ErrConflict
	}
	return catalog, nil
}

func (s *Server) hfProxyInfo(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) {
	catalog, resolved, ok := s.hfProxyCatalog(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	siblings := make([]map[string]string, 0, len(catalog.Files))
	for _, f := range catalog.Files {
		siblings = append(siblings, map[string]string{"rfilename": f.Path})
	}
	namespace, _, _ := strings.Cut(target.id, "/")
	info := map[string]any{"_id": catalog.Commit, "id": target.id, "author": namespace, "sha": catalog.Commit, "lastModified": resolved.artifact.Created.UTC().Format(hfTimeLayout),
		"private": false, "disabled": false, "gated": false, "tags": []string{}, "downloads": 0, "likes": 0, "siblings": siblings}
	if target.kind == "model" {
		info["modelId"] = target.id
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) hfProxyTree(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision, dir string) {
	if dir != "" && !hfhub.ValidPath(dir) {
		hfFail(w, 404, "not_found", "EntryNotFound", "Name a directory of this revision.")
		return
	}
	catalog, _, ok := s.hfProxyCatalog(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	query := r.URL.Query().Get("recursive")
	entries, found := catalog.Tracked().Tree(dir, query == "true" || query == "True" || query == "1")
	if !found {
		w.Header().Set("X-Repo-Commit", catalog.Commit)
		hfFail(w, 404, "not_found", "EntryNotFound", "Name a directory of this revision.")
		return
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		out = append(out, hfTreeEntry(catalog.Commit, e))
	}
	writeJSON(w, http.StatusOK, out)
}

// hfProxyResolve answers HEAD from the catalog and GET with the verified
// object through the shared read path.
func (s *Server) hfProxyResolve(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision, file string) {
	catalog, catalogResolved, ok := s.hfProxyCatalog(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	w.Header().Set("X-Repo-Commit", catalog.Commit)
	f, found := catalog.Tracked().Lookup(file)
	if !hfhub.ValidPath(file) || !found {
		hfFail(w, 404, "not_found", "EntryNotFound", "This revision has no such file.")
		return
	}
	etag := f.BlobID
	if f.LFS {
		etag = f.SHA256
	}
	w.Header().Set("X-Linked-Etag", `"`+etag+`"`)
	w.Header().Set("X-Linked-Size", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(path.Base(file), `"`, "")+`"`)
	if r.Method == http.MethodHead {
		w.Header().Set("ETag", `"`+etag+`"`)
		w.Header().Set("Content-Type", store.HFObjectMedia)
		w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	plan := &hfProxyPlan{kind: target.kind, id: target.id, catalog: catalog}
	resolved, err := s.resolveProxy(context.WithValue(r.Context(), hfProxyContextKey{}, plan), i, repo, store.HFProxyObjectPath(target.kind, target.id, f), forceRefresh(r))
	if err == nil && (resolved.artifact.Size != f.Size || f.LFS && resolved.artifact.Digest != f.SHA256) {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved.admissions = append(resolved.admissions, catalogResolved.admissions...)
	if via, ok := r.Context().Value(hfGroupVia{}).(store.Repository); ok {
		// Served through a group: the group's policy applies too.
		resolved.groups, resolved.groupRevisions = []string{via.Name}, map[string]int64{via.Name: via.SourceRevision}
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillHFProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, hfProxyFillWindow)
	defer cancel()
	result := s.fetchHFProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchHFProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, id, rest, ok := store.ParseHFProxyPath(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	plural, _ := hfhub.Plural(kind)
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_credential_authority"}
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	defer endpoint.Close()
	if revision, ok := strings.CutPrefix(rest, "revisions/"); ok {
		return s.fetchHFProxyCatalog(ctx, i, repo, lease, endpoint, plural, id, revision)
	}
	plan, _ := ctx.Value(hfProxyContextKey{}).(*hfProxyPlan)
	if plan == nil || plan.kind != kind || plan.id != id {
		return store.RetrievalResult{Failure: "upstream_huggingface_binding_changed"}
	}
	f, ok := plan.catalog.Object(kind, id, lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_huggingface_binding_changed"}
	}
	resolvePath := id + "/resolve/" + plan.catalog.Commit + "/" + f.Path
	if kind == "dataset" {
		resolvePath = "datasets/" + resolvePath
	}
	// The Hub answers resolve for large files with a redirect to signed
	// storage (its LFS CDN or Xet bridge); it is followed only to a
	// configured download source, with that source's own credential.
	base, err := url.Parse(strings.TrimRight(repo.Settings.Upstream.URL, "/") + "/")
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	target := base.JoinPath(strings.Split(resolvePath, "/")...)
	response, release, err := s.getDelivery(ctx, i, repo, target.String(), nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer release()
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode}
	switch {
	case response.StatusCode == http.StatusOK:
	case response.StatusCode == http.StatusNotFound:
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, response.StatusCode)
		return result
	case response.StatusCode >= 500:
		result.Failure = "transient_upstream_failure"
		return result
	default:
		result.Failure = "upstream_rejected_request"
		return result
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	if response.ContentLength >= 0 && response.ContentLength != f.Size {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	expected, reader := "", io.Reader(io.LimitReader(response.Body, f.Size+1))
	blobHash := hfhub.BlobHasher(f.Size)
	if f.LFS {
		expected = f.SHA256
	} else {
		reader = io.TeeReader(reader, blobHash)
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, reader, expected, f.Size)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	if object.Size != f.Size || !f.LFS && hex.EncodeToString(blobHash.Sum(nil)) != f.BlobID {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	result.FreshSeconds, result.StaleSeconds = repo.Settings.Cache.FreshSeconds, repo.Settings.Cache.StaleSeconds
	result.Object, result.MediaType = &object, store.HFObjectMedia
	return result
}

// fetchHFProxyCatalog resolves a revision to its upstream commit and records
// the commit's complete tree.
func (s *Server) fetchHFProxyCatalog(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval, endpoint *upstream.Endpoint,
	plural, id, revision string) store.RetrievalResult {
	response, err := endpoint.Get(ctx, "api/"+plural+"/"+id+"/revision/"+revision, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20+1))
	response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode}
	switch {
	case response.StatusCode == http.StatusOK:
	case response.StatusCode == http.StatusNotFound:
		// A refused credential is a failed fill, never an absent repository,
		// so admitted catalogs keep serving within their stale window.
		repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
		result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, http.StatusNotFound)
		return result
	case response.StatusCode >= 500:
		result.Failure = "transient_upstream_failure"
		return result
	default:
		result.Failure = "upstream_rejected_request"
		return result
	}
	var info struct {
		SHA string `json:"sha"`
	}
	if err != nil || len(raw) > 4<<20 || json.Unmarshal(raw, &info) != nil || !hfhub.CommitID.MatchString(info.SHA) ||
		hfhub.CommitID.MatchString(revision) && info.SHA != revision {
		result.Failure = "upstream_metadata_invalid"
		return result
	}
	catalog := store.HFProxyCatalog{Commit: info.SHA}
	next, query := "api/"+plural+"/"+id+"/tree/"+info.SHA, url.Values{"recursive": {"true"}}
	for page := 0; ; page++ {
		if page == hfProxyPageLimit {
			result.Failure = "upstream_metadata_budget"
			return result
		}
		var tree *http.Response
		if strings.HasPrefix(next, "http") {
			if !endpoint.AllowsURL(next) {
				result.Failure = "upstream_authority_failure"
				return result
			}
			tree, err = endpoint.GetURL(ctx, next, nil)
		} else {
			tree, err = endpoint.GetQuery(ctx, next, query)
		}
		if err != nil {
			result.Failure = cargoTransportFailure(err)
			return result
		}
		body, err := io.ReadAll(io.LimitReader(tree.Body, store.HFProxyCatalogBytes+1))
		tree.Body.Close()
		if tree.StatusCode != http.StatusOK || err != nil || len(body) > store.HFProxyCatalogBytes {
			result.Failure = "upstream_rejected_request"
			if tree.StatusCode >= 500 {
				result.Failure = "transient_upstream_failure"
			}
			return result
		}
		var entries []struct {
			Type string `json:"type"`
			OID  string `json:"oid"`
			Size int64  `json:"size"`
			Path string `json:"path"`
			LFS  *struct {
				OID  string `json:"oid"`
				Size int64  `json:"size"`
			} `json:"lfs"`
		}
		if json.Unmarshal(body, &entries) != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		for _, e := range entries {
			if e.Type == "directory" {
				continue
			}
			f := hfhub.File{Path: e.Path, Size: e.Size, BlobID: e.OID}
			if e.Type != "file" || e.LFS != nil && e.LFS.Size != e.Size || len(catalog.Files) >= hfhub.MaxFiles {
				result.Failure = "upstream_metadata_invalid"
				return result
			}
			if e.LFS != nil {
				f.LFS, f.SHA256 = true, e.LFS.OID
			}
			catalog.Files = append(catalog.Files, f)
		}
		link := hfNextLink(tree.Header.Get("Link"))
		if link == "" {
			break
		}
		next = link
	}
	data, err := store.EncodeHFProxyCatalog(catalog)
	if err != nil {
		result.Failure = "upstream_metadata_invalid"
		return result
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), "", int64(len(data)))
	if err != nil {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK)
	if err != nil {
		result.Failure = "upstream_cache_policy_failure"
		return result
	}
	result.StaleSeconds = repo.Settings.Cache.StaleSeconds
	result.Object, result.MediaType = &object, store.HFProxyCatalogMedia
	return result
}

// hfNextLink returns the rel="next" target of a Link header, or "".
func hfNextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
		if ok && strings.Contains(params, `rel="next"`) && strings.HasPrefix(target, "<") && strings.HasSuffix(target, ">") {
			return strings.TrimSuffix(strings.TrimPrefix(target, "<"), ">")
		}
	}
	return ""
}
