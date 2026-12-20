// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/bower"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// bowerName extracts the package a Bower path concerns: packages/NAME,
// NAME.git/... or NAME/VERSION.tar.gz.
func bowerName(p string) (string, bool) {
	if name, ok := strings.CutPrefix(p, "packages/"); ok {
		return name, bower.ValidName(name)
	}
	if name, _, ok := strings.Cut(p, ".git/"); ok {
		return name, bower.ValidName(name)
	}
	if name, _, ok := bower.ParsePackagePath(p); ok {
		return name, true
	}
	return "", false
}

// bowerGroup serves a Bower group (ADR 0151): each package resolves from
// the first member holding it, under that member's grants, while the
// registry URL keeps clients on the group. A hosted member holding any
// version of the package owns it even while none of its versions is
// consumable: a denied, unreviewed or retired version still retains the
// name, so a lower member never substitutes its own copy (ADR 0094).
func (s *Server) bowerGroup(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Bower group is read-only; publish to a hosted member.")
		return
	}
	name, ok := bowerName(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	for _, member := range repo.Settings.Members {
		owner, err := s.DB.Repository(r.Context(), i, member)
		if err != nil || owner.Format != store.BowerFormat || owner.Mode == "group" {
			continue
		}
		if owner.Mode == "hosted" {
			if held, err := s.DB.Retains(r.Context(), i, member, name+"/", store.BowerPackageMedia); err != nil || !held {
				continue
			}
		}
		if strings.HasPrefix(p, "packages/") {
			if owner.Mode == "proxy" {
				// A proxy member answers the lookup only if its upstream does.
				rec := &bufferedResponse{header: http.Header{}}
				s.bowerProxy(rec, r, i, owner, p)
				if rec.status != http.StatusOK {
					continue
				}
			}
			w.Header().Set("Cache-Control", "no-cache")
			writeJSON(w, 200, map[string]string{"name": name, "url": s.url("/bower/" + repo.Name + "/" + name + ".git")})
			return
		}
		s.bowerRepository(w, r, i, owner, p)
		return
	}
	respondErr(w, store.ErrNotFound)
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}
func (b *bufferedResponse) WriteHeader(status int) { b.status = status }

type bowerProxyKind string

func bowerProxyPathKind(p string) (bowerProxyKind, string, bool) {
	name, ok := bowerName(p)
	if !ok {
		return "", "", false
	}
	switch {
	case p == "packages/"+name:
		return "lookup", name, true
	case p == name+".git/info/refs":
		return "refs", name, true
	case p == name+".git/HEAD":
		return "head", name, true
	case p == name+".git/objects/info/packs":
		return "packs", name, true
	}
	if _, _, object := bower.ParseObjectPath(p); object {
		return "object", name, true
	}
	return "", "", false
}

var bowerRefLine = regexp.MustCompile(`^[0-9a-f]{40}\trefs/[A-Za-z0-9._/-]{1,200}$`)

// bowerProxy serves a read-only proxy of an upstream Bower registry whose
// packages are git repositories served with the dumb HTTP protocol under
// the registry (another cratectl, or static git hosting): lookups are
// rewritten to the proxy, references are cached under the cache policy,
// and each loose object is admitted only when its content matches its
// SHA-1 name.
func (s *Server) bowerProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Bower proxy is read-only; publish to a hosted repository.")
		return
	}
	kind, name, ok := bowerProxyPathKind(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	resolved, err := s.resolveProxy(r.Context(), i, repo, p, forceRefresh(r))
	if err != nil {
		respondErr(w, err)
		return
	}
	if kind == "lookup" {
		w.Header().Set("Cache-Control", "no-cache")
		writeJSON(w, 200, map[string]string{"name": name, "url": s.url("/bower/" + repo.Name + "/" + name + ".git")})
		return
	}
	s.serveResolvedArtifact(w, r, i, resolved)
}

func (s *Server) fillBowerProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	result := s.fetchBowerProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchBowerProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	kind, name, ok := bowerProxyPathKind(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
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
	response, err := endpoint.Get(ctx, lease.Path, nil)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return puppetRetrievalStatus(response, repo, lease)
	}
	result := store.RetrievalResult{Status: http.StatusOK, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	if result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, repo, lease, http.StatusOK); err != nil {
		return store.RetrievalResult{Failure: "upstream_cache_policy_failure"}
	}
	if !cargoIdentityEncoding(response) {
		result.Failure = "unexpected_upstream_encoding"
		return result
	}
	limit := int64(1 << 20)
	if kind == "object" {
		limit = 4*bower.MaxPackageBytes + 1024
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), "", response.ContentLength)
	if errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	if err != nil || object.Size > limit {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	raw, err := s.readArtifactBytes(ctx, i, store.Artifact{Digest: object.Digest, Size: object.Size}, limit)
	if err != nil {
		result.Failure = "upstream_integrity_failure"
		return result
	}
	media := "text/plain; charset=utf-8"
	switch kind {
	case "lookup":
		var lookup struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		// The package's git repository must be the upstream registry's own
		// NAME.git, which the proxy's git paths map to.
		if json.Unmarshal(raw, &lookup) != nil || lookup.Name != name || !endpoint.AllowsURL(lookup.URL) || lookup.URL != strings.TrimRight(repo.Settings.Upstream.URL, "/")+"/"+name+".git" {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		media = "application/json"
	case "refs":
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		for scanner.Scan() {
			if !bowerRefLine.MatchString(scanner.Text()) {
				result.Failure = "upstream_metadata_invalid"
				return result
			}
		}
	case "head":
		if !regexp.MustCompile(`^(ref: refs/[A-Za-z0-9._/-]{1,200}|[0-9a-f]{40})\n?$`).Match(raw) {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "packs":
		if len(raw) > 0 {
			// Packs are not proxied; only loose objects are.
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "object":
		_, id, _ := bower.ParseObjectPath(lease.Path)
		if bower.CheckObject(id, raw) != nil {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		media = store.BowerObjectMedia
	}
	result.Object, result.MediaType = &object, media
	return result
}
