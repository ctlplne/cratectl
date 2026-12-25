// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hfhub"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	hfGrantScope     = "huggingface-lfs-transfer"
	hfGrantLifetime  = 5 * time.Minute
	hfUploadTimeout  = 30 * time.Minute
	hfBatchObjects   = 1000
	hfBatchBytes     = 1 << 20
	hfPreuploadFiles = 256
	hfCommitBody     = 96 << 20
	hfCommitLine     = 16 << 20
	hfCommitOps      = 10000
	hfListPage       = 1000
	hfTimeLayout     = "2006-01-02T15:04:05.000Z"
)

// hfProtocolResponse marks a Hugging Face Hub API request, whose errors are
// {"error": MESSAGE} with the message also in X-Error-Message, which
// huggingface_hub reports.
type hfProtocolResponse struct{ http.ResponseWriter }

func (w hfProtocolResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w hfProtocolResponse) ReadFrom(src io.Reader) (int64, error) {
	return copyResponseBody(w.ResponseWriter, src)
}

func hfFail(w http.ResponseWriter, status int, code, hfCode, action string) {
	if hfCode != "" {
		w.Header().Set("X-Error-Code", hfCode)
	}
	fail(w, status, code, action)
}

// hfTarget is a Hub repository named by a request.
type hfTarget struct {
	kind, plural, id string
}

func hfRepoTarget(plural, namespace, name string) (hfTarget, bool) {
	kind := map[string]string{"models": "model", "datasets": "dataset"}[plural]
	id := namespace + "/" + name
	if kind == "" || !hfhub.ValidRepoID(id) {
		return hfTarget{}, false
	}
	return hfTarget{kind: kind, plural: plural, id: id}, true
}

// webPath is the repository's path under the endpoint, as the Hub writes it:
// models at NAMESPACE/NAME, datasets at datasets/NAMESPACE/NAME.
func (t hfTarget) webPath() string {
	if t.kind == "model" {
		return t.id
	}
	return t.plural + "/" + t.id
}

// selectorPath is the path selectors match for a request about one model or
// dataset: models/NAMESPACE/NAME/ or datasets/NAMESPACE/NAME/ (ADR 0253).
func (t hfTarget) selectorPath() string { return t.plural + "/" + t.id + "/" }

// hfRequestPath is the selector path of a request that names one model or
// dataset. A creation names it only in its body, so hfCreate sets the path.
// Listings carry none.
func hfRequestPath(method, p string) string {
	switch {
	case p == "api/whoami-v2":
		return store.ServiceDocument
	case method == http.MethodPost && (p == "api/repos/create" || p == "api/validate-yaml"):
		return store.UnnamedUpload
	}
	parts, plural := strings.Split(p, "/"), "models"
	switch {
	case len(parts) >= 4 && parts[0] == "api":
		plural, parts = parts[1], parts[2:]
	case len(parts) >= 5 && parts[0] == "datasets":
		plural, parts = "datasets", parts[1:]
	case len(parts) < 4 || parts[0] == "api":
		return ""
	}
	name := parts[1]
	if strings.Join(parts[2:], "/") == "info/lfs/objects/batch" {
		name = strings.TrimSuffix(name, ".git")
	}
	target, ok := hfRepoTarget(plural, parts[0], name)
	if !ok {
		return ""
	}
	return target.selectorPath()
}

// huggingFace serves the Hugging Face Hub API subset huggingface_hub uses
// for model and dataset repositories, for a hosted repository at
// /huggingface/REPOSITORY: repository creation, revision and tree reads,
// file resolution, preupload, LFS batch uploads and commits.
func (s *Server) huggingFace(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if repo.Mode == "proxy" {
		s.hfProxy(w, r, i, repo, p)
		return
	}
	if repo.Mode == "group" {
		s.hfGroup(w, r, i, repo, p)
		return
	}
	if repo.Mode != "hosted" {
		respondErr(w, store.ErrNotFound)
		return
	}
	endpoint := s.url("/huggingface/" + repo.Name)
	parts := strings.Split(p, "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case p == "api/whoami-v2" && get:
		role := "read"
		if i.CanWrite() {
			role = "write"
		}
		writeJSON(w, http.StatusOK, map[string]any{"type": "user", "name": i.Actor, "fullname": i.Actor, "orgs": []any{},
			"auth": map[string]any{"type": "access_token", "accessToken": map[string]string{"displayName": "cratectl tenant token", "role": role}}})
	case p == "api/repos/create" && r.Method == http.MethodPost:
		s.hfCreate(w, r, i, repo, endpoint)
	case (p == "api/models" || p == "api/datasets") && get:
		s.hfList(w, r, i, repo, strings.TrimSuffix(parts[1], "s"), endpoint)
	case p == "api/validate-yaml" && r.Method == http.MethodPost:
		hfValidateYAML(w, r)
	case len(parts) >= 4 && parts[0] == "api" && (parts[1] == "models" || parts[1] == "datasets"):
		target, ok := hfRepoTarget(parts[1], parts[2], parts[3])
		if !ok {
			hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
			return
		}
		rest := parts[4:]
		switch {
		case len(rest) == 0 && get:
			s.hfInfo(w, r, i, repo, target, hfhub.Branch)
		case len(rest) == 2 && rest[0] == "revision" && get:
			s.hfInfo(w, r, i, repo, target, rest[1])
		case len(rest) >= 2 && rest[0] == "tree" && get:
			s.hfTree(w, r, i, repo, target, rest[1], strings.Join(rest[2:], "/"))
		case len(rest) == 2 && rest[0] == "preupload" && r.Method == http.MethodPost:
			s.hfPreupload(w, r, i, repo, target, rest[1])
		case len(rest) == 2 && rest[0] == "commit" && r.Method == http.MethodPost:
			s.hfCommit(w, r, i, repo, target, rest[1], endpoint)
		case len(rest) == 1 && rest[0] == "refs" && get:
			s.hfRefs(w, r, i, repo, target)
		case len(rest) == 2 && rest[0] == "branch" && r.Method == http.MethodPost:
			s.hfCreateBranch(w, r, i, repo, target, rest[1])
		case len(rest) == 2 && rest[0] == "tag" && r.Method == http.MethodPost:
			s.hfCreateTag(w, r, i, repo, target, rest[1])
		default:
			fail(w, 405, "method_not_allowed", "This Hub operation is not supported; pull requests, deleting branches or tags and repository deletion are managed through cratectl.")
		}
	default:
		// NAMESPACE/NAME/resolve/REVISION/FILE and NAMESPACE/NAME.git/info/lfs/objects/batch,
		// with a datasets/ prefix for datasets.
		plural := "models"
		if len(parts) > 0 && parts[0] == "datasets" {
			plural, parts = "datasets", parts[1:]
		}
		if len(parts) == 6 && strings.HasSuffix(parts[1], ".git") && strings.Join(parts[2:], "/") == "info/lfs/objects/batch" && r.Method == http.MethodPost {
			target, ok := hfRepoTarget(plural, parts[0], strings.TrimSuffix(parts[1], ".git"))
			if !ok {
				hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
				return
			}
			s.hfBatch(w, r, i, repo, target)
			return
		}
		if len(parts) >= 5 && parts[2] == "resolve" && get {
			target, ok := hfRepoTarget(plural, parts[0], parts[1])
			if !ok {
				hfFail(w, 404, "not_found", "RepoNotFound", "Name a NAMESPACE/NAME model or dataset repository.")
				return
			}
			s.hfResolve(w, r, i, repo, target, parts[3], strings.Join(parts[4:], "/"))
			return
		}
		fail(w, 404, "not_found", "Use HF_ENDPOINT="+endpoint+" with huggingface_hub.")
	}
}

// hfRevision resolves a revision and reports a missing repository or
// revision the way the Hub does.
func (s *Server) hfRevision(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) (store.HFRevision, bool) {
	rev, err := s.DB.HFRevision(r.Context(), i, repo.Name, target.kind, target.id, revision)
	if err == nil {
		return rev, true
	}
	if !errors.Is(err, store.ErrNotFound) {
		respondErr(w, err)
		return rev, false
	}
	if revision != hfhub.Branch {
		if _, err := s.DB.HFRevision(r.Context(), i, repo.Name, target.kind, target.id, hfhub.Branch); err == nil {
			hfFail(w, 404, "not_found", "RevisionNotFound", "Name a branch, a tag or a consumable commit of this repository.")
			return rev, false
		}
	}
	hfFail(w, 404, "not_found", "RepoNotFound", "The repository does not exist or has no consumable revision.")
	return rev, false
}

func (s *Server) hfInfo(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) {
	rev, ok := s.hfRevision(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	s.writeHFInfo(w, r, i, target, rev)
}

// writeHFInfo answers a repository's info at a resolved revision, with the
// metadata of that revision's card.
func (s *Server) writeHFInfo(w http.ResponseWriter, r *http.Request, i store.Identity, target hfTarget, rev store.HFRevision) {
	card, err := s.hfCard(r.Context(), i, rev)
	if err != nil {
		respondErr(w, err)
		return
	}
	siblings := make([]map[string]string, 0, len(rev.Commit.Files))
	for _, f := range rev.Commit.Files {
		siblings = append(siblings, map[string]string{"rfilename": f.Path})
	}
	namespace, _, _ := strings.Cut(target.id, "/")
	modified := rev.Created.UTC().Format(hfTimeLayout)
	info := map[string]any{"_id": rev.ID, "id": target.id, "author": namespace, "sha": rev.ID, "lastModified": modified,
		"private": false, "disabled": false, "gated": false, "tags": append([]string{}, card.Tags...), "likes": 0, "siblings": siblings}
	if target.kind == "model" {
		info["modelId"] = target.id
	}
	if card.PipelineTag != "" {
		info["pipeline_tag"] = card.PipelineTag
	}
	if card.LibraryName != "" {
		info["library_name"] = card.LibraryName
	}
	if card.Data != nil {
		info["cardData"] = card.Data
	}
	writeJSON(w, http.StatusOK, info)
}

func hfTreeEntry(commit string, e hfhub.Entry) map[string]any {
	if e.Directory {
		h := crypt.CompatibilityHash("sha1")
		_, _ = h.Write([]byte("cratectl-directory\x00" + commit + "\x00" + e.Path))
		return map[string]any{"type": "directory", "oid": hex.EncodeToString(h.Sum(nil)), "size": 0, "path": e.Path}
	}
	out := map[string]any{"type": "file", "oid": e.BlobID, "size": e.Size, "path": e.Path}
	if e.LFS {
		out["lfs"] = map[string]any{"oid": e.SHA256, "size": e.Size, "pointerSize": len(hfhub.LFSPointer(e.SHA256, e.Size))}
	}
	return out
}

func (s *Server) hfTree(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision, dir string) {
	if dir != "" && !hfhub.ValidPath(dir) {
		hfFail(w, 404, "not_found", "EntryNotFound", "Name a directory of this revision.")
		return
	}
	rev, ok := s.hfRevision(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	writeHFTree(w, r, rev, dir)
}

// writeHFTree answers a tree listing at a resolved revision.
func writeHFTree(w http.ResponseWriter, r *http.Request, rev store.HFRevision, dir string) {
	entries, found := rev.Commit.Tree(dir, r.URL.Query().Get("recursive") == "true" || r.URL.Query().Get("recursive") == "True" || r.URL.Query().Get("recursive") == "1")
	if !found {
		w.Header().Set("X-Repo-Commit", rev.ID)
		hfFail(w, 404, "not_found", "EntryNotFound", "Name a directory of this revision.")
		return
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		out = append(out, hfTreeEntry(rev.ID, e))
	}
	writeJSON(w, http.StatusOK, out)
}

// hfResolve serves a file of a revision through the shared read path, with
// the headers huggingface_hub reads before downloading.
func (s *Server) hfResolve(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision, file string) {
	rev, ok := s.hfRevision(w, r, i, repo, target, revision)
	if !ok {
		return
	}
	w.Header().Set("X-Repo-Commit", rev.ID)
	f, found := rev.Commit.Lookup(file)
	if !hfhub.ValidPath(file) || !found {
		hfFail(w, 404, "not_found", "EntryNotFound", "This revision has no such file.")
		return
	}
	prefix, _ := store.HFPrefix(target.kind, target.id)
	resolved, err := s.resolve(r.Context(), i, repo, store.HFObjectPath(prefix, f.SHA256), false)
	if err == nil && (resolved.artifact.Digest != f.SHA256 || resolved.artifact.Size != f.Size) {
		err = store.ErrNotFound
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	etag := f.BlobID
	if f.LFS {
		etag = f.SHA256
	}
	w.Header().Set("X-Linked-Etag", `"`+etag+`"`)
	w.Header().Set("X-Linked-Size", strconv.FormatInt(f.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(path.Base(file), `"`, "")+`"`)
	s.serveResolvedArtifact(w, r, i, resolved)
}

// hfCreate creates a Hub repository in the namespace the client names, with
// an initial empty commit on main, as the Hub does.
// hfList answers model and dataset listings: the repositories a reader can
// consume, filtered by search (a case-insensitive ID substring) and author
// (the namespace), ordered by ID or newest main revision first, and paged
// with a Link header as the Hub does. Other Hub filters are refused rather
// than ignored.
func (s *Server) hfList(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, kind, endpoint string) {
	q := r.URL.Query()
	for key, values := range q {
		repeated := key == "filter" || key == "expand"
		if !repeated && !slices.Contains([]string{"search", "author", "limit", "cursor", "sort", "direction", "pipeline_tag", "full", "cardData", "gated"}, key) ||
			!repeated && len(values) != 1 || len(values) > hfListFilters {
			fail(w, 400, "unsupported_filter", "cratectl lists repositories by search, author, filter (card tags), pipeline_tag, gated, sort=lastModified or downloads, direction and limit; other Hub filters are not supported.")
			return
		}
	}
	filters, pipeline := q["filter"], q.Get("pipeline_tag")
	full, fullOK := hfFlag(q.Get("full"))
	cardData, cardDataOK := hfFlag(q.Get("cardData"))
	gated, gatedOK := hfFlag(q.Get("gated"))
	expand := q["expand"]
	valid := fullOK && cardDataOK && gatedOK && (pipeline == "" || hfhub.ValidCardTag(pipeline))
	for _, filter := range filters {
		valid = valid && hfhub.ValidCardTag(filter)
	}
	for _, property := range expand {
		valid = valid && hfListProperties[property]
	}
	if !valid {
		fail(w, 400, "unsupported_filter", "Filter by card tags and pipeline_tag of at most 128 bytes, and expand only author, cardData, downloads, gated, lastModified, library_name, pipeline_tag, private, sha or tags.")
		return
	}
	withCards := len(filters) > 0 || pipeline != "" || full || cardData || len(expand) > 0
	sortKey, direction := q.Get("sort"), q.Get("direction")
	limit, offset := hfListPage, 0
	var err error
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
	}
	if v := q.Get("cursor"); err == nil && v != "" {
		offset, err = strconv.Atoi(v)
	}
	if err != nil || limit < 1 || limit > hfListPage || offset < 0 || sortKey != "" && sortKey != "lastModified" && sortKey != "downloads" || direction != "" && direction != "-1" && direction != "1" {
		fail(w, 400, "invalid_listing", "Give limit 1 to "+strconv.Itoa(hfListPage)+", the cursor from a Link header, sort=lastModified, sort=downloads or none, and direction -1 or 1.")
		return
	}
	listings, err := s.DB.HFSearch(r.Context(), i, repo.Name, kind, q.Get("search"), q.Get("author"))
	switch {
	case errors.Is(err, store.ErrMetadataLimit):
		fail(w, 422, "listing_too_large", "More than "+strconv.Itoa(store.HFListLimit)+" repositories match; narrow the listing with search or author.")
		return
	case errors.Is(err, store.ErrNotFound):
		fail(w, 400, "invalid_listing", "Search with at most 256 bytes and name the author as a namespace.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	if gated {
		// Grants decide who may read a repository. None asks its readers to
		// request access first, which is what the Hub calls gated.
		listings = nil
	}
	cards := map[string]hfhub.Card{}
	if withCards {
		kept := listings[:0]
		for _, l := range listings {
			card, err := s.hfCard(r.Context(), i, l.Revision)
			if err != nil {
				respondErr(w, err)
				return
			}
			if hfCardMatches(card, filters, pipeline) {
				cards[l.ID] = card
				kept = append(kept, l)
			}
		}
		listings = kept
	}
	if sortKey == "lastModified" {
		slices.SortStableFunc(listings, func(a, b store.HFListing) int {
			if direction == "1" {
				return a.Revision.Created.Compare(b.Revision.Created)
			}
			return b.Revision.Created.Compare(a.Revision.Created)
		})
	}
	var downloads map[string]int64
	if sortKey == "downloads" || full || slices.Contains(expand, "downloads") {
		if downloads, err = s.DB.HFDownloads(r.Context(), i, repo.Name, kind); err != nil {
			respondErr(w, err)
			return
		}
	}
	if sortKey == "downloads" {
		slices.SortStableFunc(listings, func(a, b store.HFListing) int {
			if direction == "1" {
				return cmp.Compare(downloads[a.ID], downloads[b.ID])
			}
			return cmp.Compare(downloads[b.ID], downloads[a.ID])
		})
	}
	if offset > len(listings) {
		offset = len(listings)
	}
	end := min(offset+limit, len(listings))
	if end < len(listings) {
		next := url.Values{}
		maps.Copy(next, q)
		next.Set("cursor", strconv.Itoa(end))
		w.Header().Set("Link", "<"+endpoint+"/api/"+kind+"s?"+next.Encode()+">; rel=\"next\"")
	}
	out := make([]map[string]any, 0, end-offset)
	for _, l := range listings[offset:end] {
		namespace, _, _ := strings.Cut(l.ID, "/")
		entry := map[string]any{"id": l.ID, "author": namespace, "sha": l.Revision.ID, "private": false, "gated": false,
			"lastModified": l.Revision.Created.UTC().Format(hfTimeLayout)}
		if downloads != nil {
			entry["downloads"] = downloads[l.ID]
		}
		if withCards {
			card := cards[l.ID]
			entry["tags"] = append([]string{}, card.Tags...)
			if card.PipelineTag != "" {
				entry["pipeline_tag"] = card.PipelineTag
			}
			if card.LibraryName != "" {
				entry["library_name"] = card.LibraryName
			}
			if (full || cardData || slices.Contains(expand, "cardData")) && card.Data != nil {
				entry["cardData"] = card.Data
			}
		}
		if len(expand) > 0 {
			for key := range entry {
				if key != "id" && !slices.Contains(expand, key) {
					delete(entry, key)
				}
			}
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, out)
}

// hfListFilters bounds the values of one repeated listing parameter.
const hfListFilters = 16

// hfListProperties are the listing properties expand may name.
var hfListProperties = map[string]bool{"author": true, "cardData": true, "downloads": true, "gated": true, "lastModified": true, "library_name": true, "pipeline_tag": true,
	"private": true, "sha": true, "tags": true}

// hfFlag reads a boolean listing parameter as huggingface_hub sends it.
func hfFlag(v string) (bool, bool) {
	switch v {
	case "":
		return false, true
	case "true", "True", "1":
		return true, true
	case "false", "False", "0":
		return false, true
	}
	return false, false
}

// hfCard reads the card metadata of a revision: the front matter of its
// README.md, which a consumable revision serves. A README over the card
// bound has none.
func (s *Server) hfCard(ctx context.Context, i store.Identity, rev store.HFRevision) (hfhub.Card, error) {
	f, ok := rev.Commit.Lookup("README.md")
	if !ok || f.Size > hfhub.MaxCardBytes {
		return hfhub.Card{}, nil
	}
	data, err := s.readSmallArtifact(ctx, i.Tenant, store.Artifact{Digest: f.SHA256, Size: f.Size}, hfhub.MaxCardBytes)
	if err != nil {
		return hfhub.Card{}, err
	}
	card, _ := hfhub.ParseCard(data)
	return card, nil
}

// hfCardMatches reports a card carrying every filter tag and the pipeline
// tag, when one is given.
func hfCardMatches(card hfhub.Card, filters []string, pipeline string) bool {
	for _, filter := range filters {
		if !slices.Contains(card.Tags, filter) {
			return false
		}
	}
	return pipeline == "" || card.PipelineTag == pipeline
}

// hfValidateYAML answers the README metadata check huggingface_hub makes
// before an upload. cratectl stores model cards as inert files and never
// interprets their metadata, so it only bounds and shapes the request and
// reports no findings.
func hfValidateYAML(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Content  *string `json:"content"`
		RepoType string  `json:"repoType"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, hfhub.RegularLimit+64<<10))
	if err != nil || json.Unmarshal(body, &request) != nil || request.Content == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []map[string]string{{"message": "Send the README content as JSON."}}, "warnings": []any{}})
		return
	}
	if _, ok := hfhub.Plural(request.RepoType); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []map[string]string{{"message": "cratectl serves model and dataset repositories."}}, "warnings": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"errors": []any{}, "warnings": []any{}})
}

func (s *Server) hfCreate(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, endpoint string) {
	var request struct {
		Name         string `json:"name"`
		Organization string `json:"organization"`
		Type         string `json:"type"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &request) != nil {
		fail(w, 400, "invalid_json", "Send the repository name, namespace and type.")
		return
	}
	if request.Type == "" {
		request.Type = "model"
	}
	plural, ok := hfhub.Plural(request.Type)
	target, ok2 := hfRepoTarget(plural, request.Organization, request.Name)
	if !ok || !ok2 {
		fail(w, 400, "invalid_repository", "Create a model or dataset repository as NAMESPACE/NAME; name the namespace explicitly.")
		return
	}
	i.Path = target.selectorPath()
	url := endpoint + "/" + target.webPath()
	prefix, _ := store.HFPrefix(target.kind, target.id)
	initial, _, err := s.hfStageCommit(r.Context(), i, prefix, hfhub.Commit{Format: 1, Type: target.kind, Repo: target.id, Branch: hfhub.Branch,
		Author: i.Actor, Summary: "initial commit", Created: time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		err = s.DB.HFCreate(r.Context(), i, repo.Name, target.kind, target.id, initial)
	}
	if errors.Is(err, store.ErrConflict) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "You already created this " + target.kind + " repository", "url": url})
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": url, "name": target.id})
}

// hfStageCommit encodes, stages and syncs a commit document.
func (s *Server) hfStageCommit(ctx context.Context, i store.Identity, prefix string, c hfhub.Commit) (store.Artifact, string, error) {
	data, oid, err := hfhub.Encode(c)
	if err != nil {
		return store.Artifact{}, "", err
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(data), crypt.Digest(data), int64(len(data)))
	if err != nil {
		return store.Artifact{}, "", err
	}
	return store.Artifact{Path: store.HFCommitPath(prefix, oid), Digest: object.Digest, Size: object.Size, MediaType: store.HFCommitMedia, Metadata: data}, oid, nil
}

// hfPreupload tells the client which files go inline and which through
// LFS, and the stored ID of each path at the revision so unchanged files are
// skipped.
func (s *Server) hfPreupload(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) {
	var request struct {
		Files []struct {
			Path   string `json:"path"`
			Sample string `json:"sample"`
			Size   int64  `json:"size"`
		} `json:"files"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &request) != nil || len(request.Files) == 0 || len(request.Files) > hfPreuploadFiles {
		fail(w, 400, "invalid_preupload", "Send 1 to "+strconv.Itoa(hfPreuploadFiles)+" files with path, sample and size.")
		return
	}
	if !hfhub.ValidRef(revision) {
		hfFail(w, 404, "not_found", "RevisionNotFound", "Commit to a branch of this repository.")
		return
	}
	// A writer builds on the newest commit it may build on, which in a
	// repository that requires review may not be served yet.
	rev, err := s.DB.HFHead(r.Context(), i, repo.Name, target.kind, target.id, revision)
	if errors.Is(err, store.ErrNotFound) {
		s.hfMissingBranch(w, r, i, repo, target, revision)
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(request.Files))
	for _, f := range request.Files {
		sample, err := base64.StdEncoding.DecodeString(f.Sample)
		if !hfhub.ValidPath(f.Path) || err != nil || len(sample) > 512 || f.Size < 0 {
			fail(w, 422, "invalid_preupload", "Name each file with a clean relative path, a base64 sample of at most 512 bytes and its size.")
			return
		}
		mode := "lfs"
		if hfhub.Regular(f.Size, sample) {
			mode = "regular"
		}
		entry := map[string]any{"path": f.Path, "uploadMode": mode, "shouldIgnore": false}
		if existing, found := rev.Commit.Lookup(f.Path); found {
			if existing.LFS {
				entry["oid"] = existing.SHA256
			} else {
				entry["oid"] = existing.BlobID
			}
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out, "commitOid": rev.ID})
}

type hfLFSObject struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

// hfBatch answers the Git LFS batch API for uploads into a Hub repository.
// Downloads use resolve URLs instead.
func (s *Server) hfBatch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget) {
	var request struct {
		Operation string        `json:"operation"`
		Transfers []string      `json:"transfers"`
		Objects   []hfLFSObject `json:"objects"`
		HashAlgo  string        `json:"hash_algo"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, hfBatchBytes))
	if err != nil || json.Unmarshal(body, &request) != nil || request.Operation != "upload" || request.HashAlgo != "" && request.HashAlgo != "sha256" ||
		len(request.Transfers) > 0 && !slices.Contains(request.Transfers, "basic") || len(request.Objects) == 0 || len(request.Objects) > hfBatchObjects {
		fail(w, 422, "invalid_lfs_batch", "Send an upload batch of 1 to "+strconv.Itoa(hfBatchObjects)+" SHA-256 objects offering the basic transfer; download files with resolve URLs.")
		return
	}
	exists, err := s.DB.HFExists(r.Context(), i, repo.Name, target.kind, target.id)
	if err != nil {
		respondErr(w, err)
		return
	}
	if !exists {
		hfFail(w, 404, "not_found", "RepoNotFound", "Create the repository before uploading to it.")
		return
	}
	type action struct {
		Href      string `json:"href"`
		ExpiresIn int    `json:"expires_in"`
	}
	type result struct {
		OID     string            `json:"oid"`
		Size    int64             `json:"size"`
		Actions map[string]action `json:"actions,omitempty"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error,omitempty"`
	}
	results := make([]result, 0, len(request.Objects))
	for _, object := range request.Objects {
		out := result{OID: object.OID, Size: object.Size}
		objectError := func(code int, message string) {
			out.Error = &struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}{code, message}
		}
		existing, err := s.DB.HFObject(r.Context(), i, repo.Name, target.kind, target.id, object.OID)
		switch {
		case !store.ValidGitLFSOID(object.OID) || object.Size < 1:
			objectError(422, "Use a lowercase SHA-256 object ID and a positive size.")
		case err == nil && existing.Size == object.Size:
		case err == nil:
			objectError(422, "The stored object has a different size.")
		case errors.Is(err, store.ErrDenied):
			objectError(403, "Object is not accepted under this repository's policy.")
		case errors.Is(err, store.ErrDeleted):
			objectError(410, "Object was deleted; restore it through lifecycle rather than uploading it again.")
		case !errors.Is(err, store.ErrNotFound):
			respondErr(w, err)
			return
		default:
			upload, err1 := s.hfGrant(i, repo, target, object, "upload")
			verify, err2 := s.hfGrant(i, repo, target, object, "verify")
			if err := errors.Join(err1, err2); err != nil {
				respondErr(w, err)
				return
			}
			lifetime := int(hfGrantLifetime / time.Second)
			out.Actions = map[string]action{"upload": {Href: upload, ExpiresIn: lifetime}, "verify": {Href: verify, ExpiresIn: lifetime}}
		}
		results = append(results, out)
	}
	encoded, err := json.Marshal(map[string]any{"transfer": "basic", "objects": results, "hash_algo": "sha256"}, json.Deterministic(true))
	if err != nil {
		respondErr(w, err)
		return
	}
	w.Header().Set("Content-Type", gitLFSMedia)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

func (s *Server) hfGrant(i store.Identity, repo store.Repository, target hfTarget, object hfLFSObject, operation string) (string, error) {
	token, err := s.PaginationKey.SealGrant(hfGrantScope, []string{i.Tenant, i.Actor, i.Role, i.CredentialHash, repo.Name, target.kind, target.id,
		object.OID, strconv.FormatInt(object.Size, 10), operation}, time.Now().Add(hfGrantLifetime))
	if err != nil {
		return "", errors.Join(errGitLFSGrant, err)
	}
	return s.url("/huggingface/_grant/" + token + "/" + operation), nil
}

// serveHFGrant redeems an upload or verify grant. The grant carries no
// authority of its own: the sealed credential is authenticated again and the
// repository and its write authorization are read as they are now.
func (s *Server) serveHFGrant(w http.ResponseWriter, r *http.Request, rest string) {
	token, operation, _ := strings.Cut(rest, "/")
	method := map[string]string{"upload": http.MethodPut, "verify": http.MethodPost}[operation]
	if method == "" || r.Method != method {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	fields, err := s.PaginationKey.OpenGrant(hfGrantScope, token, time.Now())
	if err != nil || len(fields) != 10 || fields[9] != operation {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	size, err := strconv.ParseInt(fields[8], 10, 64)
	plural, _ := hfhub.Plural(fields[5])
	namespace, name, _ := strings.Cut(fields[6], "/")
	target, ok := hfRepoTarget(plural, namespace, name)
	if err != nil || !ok {
		fail(w, 404, "not_found", "Request a new transfer action from the batch API.")
		return
	}
	i := store.Identity{Tenant: fields[0], Actor: fields[1], Role: fields[2], CredentialHash: fields[3], Path: target.selectorPath()}
	if !s.admitTenant(w, r, i.Tenant) {
		return
	}
	object := hfLFSObject{OID: fields[7], Size: size}
	repo, err := s.DB.Repository(r.Context(), i, fields[4])
	if err == nil && (repo.Format != store.HuggingFaceFormat || repo.Mode != "hosted") {
		err = store.ErrNotFound
	}
	if err == nil && i.CanWrite() {
		err = s.DB.AuthorizeWrite(r.Context(), i, repo.Name)
	} else if err == nil {
		err = store.ErrDenied
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	prefix, _ := store.HFPrefix(target.kind, target.id)
	if operation == "verify" {
		var claimed hfLFSObject
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil || json.Unmarshal(body, &claimed) != nil || claimed != object {
			fail(w, 422, "invalid_lfs_verify", "Verify the object this action was issued for.")
			return
		}
		existing, err := s.DB.HFObject(r.Context(), i, repo.Name, target.kind, target.id, object.OID)
		if err == nil && (existing.Digest != object.OID || existing.Size != object.Size) {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != object.Size {
		fail(w, 422, "lfs_size_mismatch", "Upload exactly the object's declared size.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hfUploadTimeout)
	defer cancel()
	staged, err := s.Blobs.Put(ctx, i.Tenant, http.MaxBytesReader(w, r.Body, object.Size), object.OID, object.Size)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge), errors.Is(err, blob.ErrLength):
		fail(w, 422, "lfs_size_mismatch", "Upload exactly the object's declared size.")
		return
	case errors.Is(err, blob.ErrDigest):
		fail(w, 422, "lfs_oid_mismatch", "The uploaded bytes do not hash to the object ID.")
		return
	case errors.Is(err, blob.ErrLimit):
		fail(w, 413, "lfs_object_budget", "Reduce the object within the configured upload limit.")
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	if err := s.DB.PublishHFObject(ctx, i, repo.Name, target.kind, target.id, store.Artifact{Path: store.HFObjectPath(prefix, staged.Digest),
		Digest: staged.Digest, Size: staged.Size, MediaType: store.HFObjectMedia}); err != nil {
		respondErr(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type hfOperation struct {
	Key   string `json:"key"`
	Value struct {
		Path        string `json:"path"`
		Content     string `json:"content"`
		Encoding    string `json:"encoding"`
		Algo        string `json:"algo"`
		OID         string `json:"oid"`
		Size        int64  `json:"size"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Parent      string `json:"parentCommit"`
	} `json:"value"`
}

// hfCommit applies an NDJSON commit to main: a header, then inline files,
// LFS files that were uploaded already, and deletions. Inline contents are
// staged and synced before the commit, which records the new tree under the
// repository's write lock.
func (s *Server) hfCommit(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision, endpoint string) {
	if !hfhub.ValidRef(revision) {
		hfFail(w, 404, "not_found", "RevisionNotFound", "Commit to a branch of this repository.")
		return
	}
	if r.URL.Query().Get("create_pr") != "" {
		fail(w, 405, "method_not_allowed", "Pull requests are not supported; commit to a branch.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hfUploadTimeout)
	defer cancel()
	prefix, _ := store.HFPrefix(target.kind, target.id)
	scanner := bufio.NewScanner(http.MaxBytesReader(w, r.Body, hfCommitBody))
	scanner.Buffer(make([]byte, 0, 64<<10), hfCommitLine)
	invalid := func(action string) { fail(w, 422, "invalid_commit", action) }
	var header *hfOperation
	added := map[string]hfhub.File{}
	deleted, folders := map[string]bool{}, map[string]bool{}
	var objects []store.Artifact
	lfs := map[string]int64{}
	for count := 0; scanner.Scan(); count++ {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var op hfOperation
		if count > hfCommitOps || json.Unmarshal(line, &op) != nil {
			invalid("Send at most " + strconv.Itoa(hfCommitOps) + " NDJSON operations after one header.")
			return
		}
		if header == nil {
			if op.Key != "header" {
				invalid("Begin the commit with its header.")
				return
			}
			header = &op
			continue
		}
		p := op.Value.Path
		if !hfhub.ValidPath(p) || added[p].Path != "" || deleted[p] || folders[p] {
			invalid("Name each file once with a clean relative path without .git components.")
			return
		}
		switch op.Key {
		case "file":
			content, err := base64.StdEncoding.DecodeString(op.Value.Content)
			if op.Value.Encoding != "base64" || err != nil || len(content) >= hfhub.RegularLimit {
				invalid("Send inline files base64 encoded and under 10 MiB; upload larger files through LFS.")
				return
			}
			staged, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(content), crypt.Digest(content), int64(len(content)))
			if err != nil {
				respondErr(w, err)
				return
			}
			objects = append(objects, store.Artifact{Path: store.HFObjectPath(prefix, staged.Digest), Digest: staged.Digest, Size: staged.Size, MediaType: store.HFObjectMedia})
			added[p] = hfhub.File{Path: p, SHA256: staged.Digest, Size: staged.Size, BlobID: hfhub.BlobID(content)}
		case "lfsFile":
			if op.Value.Algo != "sha256" || !store.ValidGitLFSOID(op.Value.OID) || op.Value.Size < 1 {
				invalid("Name each LFS file by its SHA-256 object ID and size.")
				return
			}
			lfs[op.Value.OID] = op.Value.Size
			added[p] = hfhub.File{Path: p, SHA256: op.Value.OID, Size: op.Value.Size, LFS: true, BlobID: hfhub.BlobID([]byte(hfhub.LFSPointer(op.Value.OID, op.Value.Size)))}
		case "deletedFile":
			deleted[p] = true
		case "deletedFolder":
			folders[p] = true
		default:
			invalid("Supported operations are file, lfsFile, deletedFile and deletedFolder.")
			return
		}
	}
	if err := scanner.Err(); err != nil || header == nil {
		invalid("Send a complete NDJSON commit within " + strconv.Itoa(hfCommitBody>>20) + " MiB, with lines under " + strconv.Itoa(hfCommitLine>>20) + " MiB.")
		return
	}
	if header.Value.Parent != "" && !hfhub.CommitID.MatchString(header.Value.Parent) {
		invalid("Name the parent commit by its ID.")
		return
	}
	for sha, size := range lfs {
		existing, err := s.DB.HFObject(ctx, i, repo.Name, target.kind, target.id, sha)
		if err != nil || existing.Size != size {
			hfFail(w, 422, "lfs_object_missing", "", "Upload every LFS file through the batch API before committing it.")
			return
		}
	}
	var missing string
	oid, err := s.DB.HFCommit(ctx, i, repo.Name, store.HFCommitRequest{Kind: target.kind, ID: target.id, Branch: revision, Parent: header.Value.Parent,
		Objects: objects, LFS: lfs, Build: func(head store.HFRevision) (store.Artifact, error) {
			tree := map[string]hfhub.File{}
			for _, f := range head.Commit.Files {
				tree[f.Path] = f
			}
			for p := range deleted {
				if _, ok := tree[p]; !ok {
					missing = p
					return store.Artifact{}, store.ErrNotFound
				}
				delete(tree, p)
			}
			for dir := range folders {
				removed := false
				for p := range tree {
					if strings.HasPrefix(p, dir+"/") {
						delete(tree, p)
						removed = true
					}
				}
				if !removed {
					missing = dir
					return store.Artifact{}, store.ErrNotFound
				}
			}
			for p, f := range added {
				tree[p] = f
			}
			files := make([]hfhub.File, 0, len(tree))
			for _, p := range slices.Sorted(maps.Keys(tree)) {
				files = append(files, tree[p])
			}
			commit, _, err := s.hfStageCommit(ctx, i, prefix, hfhub.Commit{Format: 1, Type: target.kind, Repo: target.id, Branch: revision,
				Parent: head.ID, Author: i.Actor, Summary: header.Value.Summary, Description: header.Value.Description,
				Created: time.Now().UTC().Format(time.RFC3339Nano), Files: files})
			return commit, err
		}})
	switch {
	case errors.Is(err, hfhub.ErrHub):
		invalid("The commit's tree is invalid: a path may not be both a file and a directory, and the tree holds at most " + strconv.Itoa(hfhub.MaxFiles) + " files.")
		return
	case errors.Is(err, store.ErrHFParent):
		fail(w, 412, "parent_commit_moved", "The branch moved since the parent commit; read it again and retry.")
		return
	case errors.Is(err, store.ErrNotFound) && missing != "":
		hfFail(w, 404, "not_found", "EntryNotFound", "The revision has no file or folder "+missing+" to delete.")
		return
	case errors.Is(err, store.ErrNotFound):
		s.hfMissingBranch(w, r, i, repo, target, revision)
		return
	case err != nil:
		respondErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "commitOid": oid, "commitUrl": endpoint + "/" + target.webPath() + "/commit/" + oid,
		"commitMessage": header.Value.Summary, "hookOutput": ""})
}

// hfMissingBranch reports a write to a branch with no commit the way the Hub
// does: a missing repository, or a branch to create first.
func (s *Server) hfMissingBranch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, branch string) {
	if exists, err := s.DB.HFExists(r.Context(), i, repo.Name, target.kind, target.id); err != nil {
		respondErr(w, err)
		return
	} else if exists && branch != hfhub.Branch {
		hfFail(w, 404, "not_found", "RevisionNotFound", "Create the branch "+branch+" before committing to it.")
		return
	}
	hfFail(w, 404, "not_found", "RepoNotFound", "Create the repository before committing to it.")
}

// hfRefs lists the branches and tags a reader can resolve, as the Hub's refs
// endpoint does. cratectl has no conversion refs or pull requests.
func (s *Server) hfRefs(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget) {
	branches, tags, err := s.DB.HFRefs(r.Context(), i, repo.Name, target.kind, target.id)
	if err == nil && len(branches) == 0 {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		hfFail(w, 404, "not_found", "RepoNotFound", "The repository does not exist or has no consumable revision.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	refs := func(kind string, list []store.HFRef) []map[string]string {
		out := make([]map[string]string, 0, len(list))
		for _, ref := range list {
			out = append(out, map[string]string{"name": ref.Name, "ref": "refs/" + kind + "/" + ref.Name, "targetCommit": ref.Commit})
		}
		return out
	}
	answer := map[string]any{"branches": refs("heads", branches), "converts": []any{}, "tags": refs("tags", tags)}
	if r.URL.Query().Get("include_prs") != "" {
		answer["pullRequests"] = []any{}
	}
	writeJSON(w, http.StatusOK, answer)
}

// hfCreateBranch creates a branch at a starting revision (main's head unless
// the body names startingPoint), as huggingface_hub's create_branch asks.
func (s *Server) hfCreateBranch(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, branch string) {
	var request struct {
		StartingPoint string `json:"startingPoint"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &request) != nil {
		fail(w, 400, "invalid_branch", "Send an optional JSON body naming startingPoint.")
		return
	}
	if !hfhub.ValidRef(branch) {
		fail(w, 400, "invalid_branch", "Name a branch with letters, digits, dot, dash and underscore, not shaped like a commit ID.")
		return
	}
	start := request.StartingPoint
	if start == "" {
		start = hfhub.Branch
	}
	prefix, _ := store.HFPrefix(target.kind, target.id)
	err = s.DB.HFCreateBranch(r.Context(), i, repo.Name, target.kind, target.id, branch, start, func(from store.HFRevision) (store.Artifact, error) {
		commit, _, err := s.hfStageCommit(r.Context(), i, prefix, hfhub.Commit{Format: 1, Type: target.kind, Repo: target.id, Branch: branch,
			Parent: from.ID, Author: i.Actor, Summary: "Create branch " + branch, Created: time.Now().UTC().Format(time.RFC3339Nano), Files: from.Commit.Files})
		return commit, err
	})
	switch {
	case errors.Is(err, store.ErrConflict):
		fail(w, 409, "reference_exists", "A branch or tag named "+branch+" already exists.")
	case errors.Is(err, store.ErrNotFound):
		s.hfMissingRevision(w, r, i, repo, target)
	case err != nil:
		respondErr(w, err)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// hfCreateTag tags the commit a revision resolves to, as huggingface_hub's
// create_tag asks: the body names the tag and an optional message.
func (s *Server) hfCreateTag(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget, revision string) {
	var request struct {
		Tag     string `json:"tag"`
		Message string `json:"message"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &request) != nil || !hfhub.ValidRef(request.Tag) {
		fail(w, 400, "invalid_tag", "Send JSON naming the tag, with letters, digits, dot, dash and underscore, and an optional message.")
		return
	}
	prefix, _ := store.HFPrefix(target.kind, target.id)
	err = s.DB.HFCreateTag(r.Context(), i, repo.Name, target.kind, target.id, request.Tag, revision, func(at store.HFRevision) (store.Artifact, error) {
		data, err := hfhub.EncodeTag(hfhub.Tag{Format: 1, Type: target.kind, Repo: target.id, Name: request.Tag, Commit: at.ID, Author: i.Actor,
			Message: request.Message, Created: time.Now().UTC().Format(time.RFC3339Nano)})
		if err != nil {
			return store.Artifact{}, err
		}
		object, err := s.Blobs.Put(r.Context(), i.Tenant, bytes.NewReader(data), crypt.Digest(data), int64(len(data)))
		if err != nil {
			return store.Artifact{}, err
		}
		return store.Artifact{Path: store.HFTagPath(prefix, request.Tag), Digest: object.Digest, Size: object.Size, MediaType: store.HFTagMedia, Metadata: data}, nil
	})
	switch {
	case errors.Is(err, hfhub.ErrHub):
		fail(w, 400, "invalid_tag", "The tag message must be at most 4096 bytes of text.")
	case errors.Is(err, store.ErrConflict):
		fail(w, 409, "reference_exists", "A branch or tag named "+request.Tag+" already exists.")
	case errors.Is(err, store.ErrNotFound):
		s.hfMissingRevision(w, r, i, repo, target)
	case err != nil:
		respondErr(w, err)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// hfMissingRevision reports an unresolvable revision of a repository.
func (s *Server) hfMissingRevision(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, target hfTarget) {
	if exists, err := s.DB.HFExists(r.Context(), i, repo.Name, target.kind, target.id); err != nil {
		respondErr(w, err)
	} else if exists {
		hfFail(w, 404, "not_found", "RevisionNotFound", "Name a branch, a tag or a consumable commit of this repository.")
	} else {
		hfFail(w, 404, "not_found", "RepoNotFound", "The repository does not exist.")
	}
}
