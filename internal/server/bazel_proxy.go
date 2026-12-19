// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/bazelreg"
	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// bazelProxyPlan carries what an admitted source.json pinned into a fill.
type bazelProxyPlan struct {
	digest, url string
}

type bazelProxyContextKey struct{}

// bazelProxy serves a read-only registry proxy (ADR 0114): registry files are
// validated before they are cached, source.json names this proxy's pinned
// locators, and archives, patches and overlays must match their integrity.
func (s *Server) bazelProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	s.bazelProxyAs(w, r, i, repo, p, nil)
}

// bazelProxyAs serves a proxy's file, through a group when via names one:
// source.json then names the group's locators, and every file is served
// under the group's policy too.
func (s *Server) bazelProxyAs(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string, via *store.Repository) {
	served := repo.Name
	serve := func(resolved resolvedArtifact) {
		if via != nil {
			served = via.Name
			resolved.groups, resolved.groupRevisions = []string{via.Name}, map[string]int64{via.Name: via.SourceRevision}
		}
		s.serveResolvedArtifact(w, r, i, resolved)
	}
	if via != nil {
		served = via.Name
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A Bazel proxy is read-only; publish to a hosted registry.")
		return
	}
	if p == "bazel_registry.json" {
		s.writeBazelFile(w, r, "application/json", []byte("{}\n"))
		return
	}
	kind, c, rest, ok := store.ParseBazelProxyPath(p)
	if !ok {
		respondErr(w, store.ErrNotFound)
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	switch kind {
	case "metadata", "module":
		resolved, err := s.resolveProxy(ctx, i, repo, store.BazelProxyPrefix+p, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		serve(resolved)
		return
	}
	source, sourceResolved, err := s.bazelProxySource(ctx, i, repo, c, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	if kind == "source" {
		digest, _ := bazelreg.IntegrityDigest(source.Integrity)
		file, _ := store.BazelArchiveFileName(source.URL)
		source.URL = s.url("/bazel/" + served + "/" + store.BazelProxyArchivePath(c, digest, file))
		body, err := json.Marshal(source)
		if err != nil {
			respondErr(w, err)
			return
		}
		s.writeBazelFile(w, r, "application/json", body)
		return
	}
	integrity, target := "", ""
	switch kind {
	case "archive":
		integrity, target = source.Integrity, source.URL
	case "patch":
		integrity = source.Patches[rest]
	case "overlay":
		integrity = source.Overlay[rest]
	}
	digest, ok := bazelreg.IntegrityDigest(integrity)
	file, _ := store.BazelArchiveFileName(source.URL)
	if !ok || kind == "archive" && (digest != rest || p != store.BazelProxyArchivePath(c, digest, file)) {
		respondErr(w, store.ErrNotFound)
		return
	}
	plan := &bazelProxyPlan{digest: digest, url: target}
	resolved, err := s.resolveProxy(context.WithValue(ctx, bazelProxyContextKey{}, plan), i, repo, store.BazelProxyPrefix+p, force)
	if err == nil && resolved.artifact.Digest != digest {
		err = store.ErrConflict
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	resolved.admissions = append(resolved.admissions, sourceResolved.admissions...)
	serve(resolved)
}

// bazelProxySource admits a version's validated source.json.
func (s *Server) bazelProxySource(ctx context.Context, i store.Identity, repo store.Repository, c bazelreg.Coordinate, force bool) (bazelreg.Source, resolvedArtifact, error) {
	resolved, err := s.resolveProxy(ctx, i, repo, store.BazelProxyPrefix+"modules/"+c.Name+"/"+c.Version+"/source.json", force)
	if err != nil {
		return bazelreg.Source{}, resolved, err
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		return bazelreg.Source{}, resolved, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, bazelreg.MaxSourceBytes+1))
	if err != nil {
		return bazelreg.Source{}, resolved, err
	}
	source, err := bazelreg.ParseSource(data)
	if err != nil {
		return bazelreg.Source{}, resolved, store.ErrConflict
	}
	return source, resolved, nil
}

func (s *Server) fillBazelProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()
	result := s.fetchBazelProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchBazelProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	p, ok := strings.CutPrefix(lease.Path, store.BazelProxyPrefix)
	kind, c, _, valid := store.ParseBazelProxyPath(p)
	if !ok || !valid || repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	config := *repo.Settings.Upstream
	plan, _ := ctx.Value(bazelProxyContextKey{}).(*bazelProxyPlan)
	if (kind == "archive" || kind == "patch" || kind == "overlay") && plan == nil {
		return store.RetrievalResult{Failure: "upstream_bazel_binding_changed"}
	}
	var response *http.Response
	var err error
	if kind == "archive" {
		// The archive URL comes from the module's admitted source.json and
		// may redirect, as GitHub release downloads do, to another
		// configured download source.
		if _, err = downloadSource(repo, plan.url); err != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
		var release func()
		response, release, err = s.getDelivery(ctx, i, repo, plan.url, nil)
		defer release()
	} else {
		credential, credentialErr := s.credential(i.Tenant, config)
		if credentialErr != nil {
			return store.RetrievalResult{Failure: "upstream_credential_authority"}
		}
		endpoint, endpointErr := upstream.New(config, credential, s.PrivateUpstreamNetworks...)
		if endpointErr != nil {
			return store.RetrievalResult{Failure: "upstream_authority_failure"}
		}
		defer endpoint.Close()
		response, err = endpoint.Get(ctx, p, nil)
	}
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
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
	result.FreshSeconds, result.StaleSeconds = repo.Settings.Cache.FreshSeconds, repo.Settings.Cache.StaleSeconds
	if plan != nil {
		limit := int64(bazelreg.MaxRegistryBytes * 16)
		if kind == "archive" {
			limit = bazelreg.MaxArchiveBytes
		}
		object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, limit+1), plan.digest, -1)
		if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrLength) {
			result.Failure = "upstream_integrity_failure"
			return result
		}
		if err != nil || object.Size > limit {
			result.Failure = "upstream_transfer_failure"
			return result
		}
		result.Object, result.MediaType = &object, store.BazelProxyFileMedia
		return result
	}
	fresh, stale, err := cachePolicy(response.Header, repo, lease, http.StatusOK)
	if err != nil {
		result.Failure = "upstream_cache_policy_failure"
		return result
	}
	result.FreshSeconds, result.StaleSeconds = fresh, stale
	data, err := io.ReadAll(io.LimitReader(response.Body, bazelreg.MaxRegistryBytes+1))
	if err != nil || len(data) > bazelreg.MaxRegistryBytes {
		result.Failure = "upstream_metadata_budget"
		return result
	}
	var body []byte
	media := store.BazelProxyJSONMedia
	switch kind {
	case "metadata":
		versions, yanked, err := bazelreg.ParseMetadata(data)
		if err == nil {
			body, err = json.Marshal(map[string]any{"homepage": "", "maintainers": []any{}, "versions": versions, "yanked_versions": yanked})
		}
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	case "module":
		if name, version, ok := bazelreg.DeclaredModule(data); !ok || name != c.Name || version != c.Version || len(data) > bazelreg.MaxModuleFileBytes {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		body, media = data, store.BazelProxyTextMedia
	case "source":
		source, err := bazelreg.ParseSource(data)
		if err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		// The archive must be fetched from the source or a configured
		// download source, so the credential never leaves them.
		if _, ok := store.BazelArchiveFileName(source.URL); !ok {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
		if _, err := downloadSource(repo, source.URL); err != nil {
			result.Failure = "upstream_authority_failure"
			return result
		}
		if body, err = json.Marshal(source); err != nil {
			result.Failure = "upstream_metadata_invalid"
			return result
		}
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(body), "", int64(len(body)))
	if err != nil {
		result.Failure = "upstream_transfer_failure"
		return result
	}
	result.Object, result.MediaType = &object, media
	return result
}
