// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

type rubyGemsProxyContextKey struct{}

// rubyGemsProxy serves a read-only RubyGems proxy (ADR 0097). The upstream
// versions index is passed through as checked; each info file is rebuilt
// from the admitted upstream info file under current policy; gemspecs and
// archives come from archives stored under the SHA-256 their info line
// advertised.
func (s *Server) rubyGemsProxy(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, request string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "A RubyGems proxy is read-only; push to a hosted repository.")
		return
	}
	ctx := r.Context()
	force := forceRefresh(r)
	switch {
	case request == "":
		// RubyGems 3.4 probes the source root with HEAD and uses the compact
		// index only when it answers; otherwise it falls back to the Marshal
		// specs indexes, which a proxy serves only for gem search.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-cache")
		_, _ = io.WriteString(w, "cratectl RubyGems proxy: compact index at versions and info/NAME\n")
	case request == "versions":
		resolved, err := s.resolveProxy(ctx, i, repo, store.RubyGemsProxyVersionsPath, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		// Releases the proxy withholds leave the index too (ADR 0217).
		withheld, err := s.DB.RubyGemsProxyWithheld(ctx, i, repo)
		if err != nil {
			respondErr(w, err)
			return
		}
		if len(withheld) > 0 {
			s.serveRubyGemsWithheldVersions(w, r, i, resolved, withheld)
			return
		}
		digest, err := hex.DecodeString(resolved.artifact.Digest)
		if err != nil {
			respondErr(w, store.ErrConflict)
			return
		}
		// The digest covers the whole index, so a client appending a range
		// detects an index the upstream rewrote instead of appending to it.
		w.Header().Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("Cache-Control", "private, no-cache")
		s.serveResolvedArtifact(w, r, i, resolved)
	case request == "specs.4.8.gz" || request == "latest_specs.4.8.gz" || request == "prerelease_specs.4.8.gz":
		s.rubyGemsProxySpecs(w, r, i, repo, strings.TrimSuffix(request, ".4.8.gz"), force)
	case strings.HasPrefix(request, "info/"):
		name := strings.TrimPrefix(request, "info/")
		listed, catalog, err := s.rubyGemsProxyReleases(ctx, i, repo, name, force)
		if err == nil && len(listed) == 0 {
			err = store.ErrNotFound
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		entries := make([]rubygem.InfoEntry, len(listed))
		for index, release := range listed {
			entries[index] = release.Entry
		}
		s.serveRubyGemsText(w, r, name, rubygem.InfoFile(name, "cratectl-catalog: sha256:"+catalog.artifact.Digest, entries))
	case request == "api/v1/dependencies" || request == "api/v1/dependencies.json":
		s.rubyGemsProxyDependencies(w, r, i, repo, strings.HasSuffix(request, ".json"), force)
	case strings.HasPrefix(request, "quick/Marshal.4.8/") && strings.HasSuffix(request, ".gemspec.rz"):
		file := strings.TrimSuffix(strings.TrimPrefix(request, "quick/Marshal.4.8/"), ".gemspec.rz") + ".gem"
		resolved, err := s.rubyGemsProxyArchive(ctx, i, repo, file, force)
		if err != nil {
			respondErr(w, err)
			return
		}
		rubyGemsThroughGroup(ctx, &resolved)
		// The gemspec is generated from the stored archive's checked
		// specification, so policy is checked again as for a download.
		current, err := s.guardResolved(ctx, i, resolved)
		if err == nil && current.Digest != resolved.artifact.Digest {
			err = store.ErrConflict
		}
		var gem store.RubyGem
		if err == nil {
			gem, err = store.ValidateRubyGemsProxyArchive(current)
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		var compressed bytes.Buffer
		writer := zlib.NewWriter(&compressed)
		_, err = writer.Write(rubygem.Gemspec(gem.Spec))
		if closeErr := writer.Close(); err != nil || closeErr != nil {
			respondErr(w, errors.Join(err, closeErr))
			return
		}
		s.serveRubyGemsBinary(w, r, gem.Spec.FullName()+".gemspec.rz", "application/octet-stream", compressed.Bytes())
	case strings.HasPrefix(request, rubygem.GemDirectory) && strings.HasSuffix(request, ".gem"):
		resolved, err := s.rubyGemsProxyArchive(ctx, i, repo, strings.TrimPrefix(request, rubygem.GemDirectory), force)
		if err != nil {
			respondErr(w, err)
			return
		}
		rubyGemsThroughGroup(ctx, &resolved)
		tuple, _, _ := rubygem.ParsePinnedPath(resolved.artifact.Path)
		w.Header().Set("Content-Disposition", `attachment; filename="`+tuple.FullName()+`.gem"`)
		s.serveResolvedArtifact(w, r, i, resolved)
	default:
		respondErr(w, store.ErrNotFound)
	}
}

// rubyGemsProxyReleases admits the upstream info file for name and lists the
// releases current policy lets the caller see.
func (s *Server) rubyGemsProxyReleases(ctx context.Context, i store.Identity, repo store.Repository, name string, force bool) ([]store.RubyGemsProxyListed, resolvedArtifact, error) {
	if !rubygem.ValidName(name) {
		return nil, resolvedArtifact{}, store.ErrNotFound
	}
	catalog, err := s.resolveProxy(ctx, i, repo, store.RubyGemsProxyCatalogPath(name), force)
	if err != nil {
		return nil, catalog, err
	}
	// Through a reviewed group, only allowed releases are listed.
	via, _ := ctx.Value(rubyGemsGroupVia{}).(store.Repository)
	listed, err := s.DB.RubyGemsProxyReleases(ctx, i, repo, name, catalog.artifact.Digest, s.NativeVersionLimit, catalog.admissions, via.RequireReview)
	return listed, catalog, err
}

// rubyGemsProxyArchive maps a client's NAME-VERSION[-PLATFORM].gem file name
// to the pinned locator of the release an admitted info file advertises, and
// resolves it. A name containing '-' can make the file name ambiguous; the
// first candidate whose info file lists the release wins.
func (s *Server) rubyGemsProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, file string, force bool) (resolvedArtifact, error) {
	for _, tuple := range rubygem.ArchiveCandidates(file) {
		resolved, found, err := s.rubyGemsProxyRelease(ctx, i, repo, tuple, force)
		if found || err != nil {
			return resolved, err
		}
	}
	return resolvedArtifact{}, store.ErrNotFound
}

// rubyGemsProxyRelease resolves one release, read as tuple, from the info
// file the proxy admitted for its name; found is false when that file does
// not list it.
func (s *Server) rubyGemsProxyRelease(ctx context.Context, i store.Identity, repo store.Repository, tuple rubygem.NameTuple, force bool) (resolvedArtifact, bool, error) {
	catalog, err := s.resolveProxy(ctx, i, repo, store.RubyGemsProxyCatalogPath(tuple.Name), force)
	if errors.Is(err, store.ErrNotFound) {
		return resolvedArtifact{}, false, nil
	}
	if err != nil {
		return resolvedArtifact{}, false, err
	}
	entries, err := store.DecodeRubyGemsProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		return resolvedArtifact{}, false, err
	}
	entry, ok := entries[store.RubyGemsReleaseKey(tuple)]
	if !ok {
		return resolvedArtifact{}, false, nil
	}
	p := rubygem.PinnedPath(tuple, entry.Checksum)
	plan := &store.RubyGemsProxyAdmission{CatalogDigest: catalog.artifact.Digest, Generations: catalog.admissions}
	if _, err := s.DB.RubyGemsProxyBinding(ctx, i, repo, p, plan.CatalogDigest, plan.Generations); err != nil {
		return resolvedArtifact{}, false, err
	}
	resolved, err := s.resolveProxy(context.WithValue(ctx, rubyGemsProxyContextKey{}, plan), i, repo, p, force)
	if err != nil {
		return resolved, false, err
	}
	// The proxy's current signature policy admits what it cached (ADR 0218).
	gem, err := store.ValidateRubyGemsProxyArchive(resolved.artifact)
	if err == nil {
		err = admitRubyGem(repo, gem)
	}
	if err != nil {
		return resolved, true, err
	}
	resolved.rubyGemsProxy = plan
	resolved.admissions = append(resolved.admissions, plan.Generations...)
	return resolved, true, nil
}

// rubyGemsProxySpecs serves the Marshal specs indexes that gem search reads in
// RubyGems clients without compact-index search, such as Ubuntu 24.04's 3.4,
// derived from the proxy's versions index without the releases it withholds
// (ADR 0229). The stored index is re-checked before headers, as every served
// artifact is.
func (s *Server) rubyGemsProxySpecs(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, kind string, force bool) {
	ctx := r.Context()
	resolved, err := s.resolveProxy(ctx, i, repo, store.RubyGemsProxyVersionsPath, force)
	if err != nil {
		respondErr(w, err)
		return
	}
	withheld, err := s.DB.RubyGemsProxyWithheld(ctx, i, repo)
	if err != nil {
		respondErr(w, err)
		return
	}
	f, err := s.Blobs.OpenVerified(ctx, i.Tenant, resolved.artifact.Digest, resolved.artifact.Size)
	if err != nil {
		respondErr(w, err)
		return
	}
	tuples, err := rubygem.VersionsSpecs(f, kind, withheld)
	f.Close()
	if errors.Is(err, rubygem.ErrSpecsBudget) {
		fail(w, 503, "rubygems_specs_budget", "The upstream lists more releases than a Marshal specs index may hold; search with a RubyGems client that reads the compact index.")
		return
	}
	if err != nil {
		respondErr(w, err)
		return
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err = writer.Write(rubygem.SpecsIndex(tuples))
	if closeErr := writer.Close(); err != nil || closeErr != nil {
		respondErr(w, errors.Join(err, closeErr))
		return
	}
	if current, err := s.guardResolved(ctx, i, resolved); err != nil || current.Digest != resolved.artifact.Digest {
		if err == nil {
			err = store.ErrConflict
		}
		respondErr(w, err)
		return
	}
	s.serveRubyGemsBinary(w, r, kind+".4.8.gz", "application/octet-stream", compressed.Bytes())
}

// rubyGemsProxyDependencies answers the legacy dependency API from admitted
// info files, so RubyGems releases that predate the compact index resolve
// through the proxy too.
func (s *Server) rubyGemsProxyDependencies(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, asJSON, force bool) {
	names, ok := rubyGemsDependencyQuery(w, r)
	if !ok {
		return
	}
	var specs []rubygem.Spec
	for _, name := range names {
		if !rubygem.ValidName(name) {
			continue
		}
		listed, _, err := s.rubyGemsProxyReleases(r.Context(), i, repo, name, force)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			respondErr(w, err)
			return
		}
		for _, release := range listed {
			specs = append(specs, release.Entry.Spec(name))
		}
	}
	s.writeRubyGemsDependencies(w, r, specs, asJSON)
}

func (s *Server) fillRubyGemsProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	result := s.fetchRubyGemsProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

func (s *Server) fetchRubyGemsProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	versions := lease.Path == store.RubyGemsProxyVersionsPath
	name, catalog := strings.CutPrefix(lease.Path, store.RubyGemsFormat+"-catalog/info/")
	var remote string
	var entry rubygem.InfoEntry
	var tuple rubygem.NameTuple
	var plan *store.RubyGemsProxyAdmission
	switch {
	case versions:
		remote = "versions"
	case catalog:
		if !rubygem.ValidName(name) {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		remote = "info/" + name
	default:
		plan, _ = ctx.Value(rubyGemsProxyContextKey{}).(*store.RubyGemsProxyAdmission)
		var err error
		if plan != nil {
			entry, err = s.DB.RubyGemsProxyBinding(ctx, i, repo, lease.Path, plan.CatalogDigest, plan.Generations)
		}
		if plan == nil || err != nil {
			return store.RetrievalResult{Failure: "upstream_rubygems_binding_changed"}
		}
		tuple, _, _ = rubygem.ParsePinnedPath(lease.Path)
		remote = rubygem.GemDirectory + tuple.FullName() + ".gem"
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
	response, err := endpoint.Get(ctx, remote, validators)
	if err != nil {
		return store.RetrievalResult{Failure: cargoTransportFailure(err)}
	}
	defer response.Body.Close()
	result := store.RetrievalResult{Status: response.StatusCode, RubyGemsProxy: plan}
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
		switch {
		case versions:
			result.Failure = s.stageRubyGemsProxyVersions(ctx, i, response, &result)
		case catalog:
			result.Failure = s.stageRubyGemsProxyCatalog(ctx, i, name, response.Body, &result)
		default:
			if result.Failure = s.stageRubyGemsProxyArchive(ctx, i, repo, entry, tuple, response, &result); result.Failure == "" {
				result.PublishedAt = s.rubyGemsPublished(ctx, endpoint, tuple)
			}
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

// stageRubyGemsProxyVersions stores the upstream versions index and checks
// it line by line from the stored bytes.
func (s *Server) stageRubyGemsProxyVersions(ctx context.Context, i store.Identity, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > rubygem.MaxVersionsBytes {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, rubygem.MaxVersionsBytes+1), "", response.ContentLength)
	if err != nil {
		return "upstream_transfer_failure"
	}
	if object.Size > rubygem.MaxVersionsBytes {
		return "upstream_metadata_budget"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	gems, err := rubygem.CheckVersionsIndex(file)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	metadata, err := json.Marshal(store.RubyGemsProxyVersions{Gems: gems}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.RubyGemsProxyVersionsMedia, metadata
	return ""
}

// stageRubyGemsProxyCatalog keeps each well-formed release of the upstream
// info file, bound to the archive SHA-256 it advertised.
func (s *Server) stageRubyGemsProxyCatalog(ctx context.Context, i store.Identity, name string, input io.Reader, result *store.RetrievalResult) string {
	limit := min(int64(rubygem.MaxInfoBytes), s.NativeMetadataBytes)
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return "upstream_metadata_budget"
	}
	entries, err := rubygem.ParseInfo(raw, s.NativeVersionLimit)
	if err != nil {
		return "upstream_metadata_invalid"
	}
	catalog := make(map[string]rubygem.InfoEntry, len(entries))
	for _, entry := range entries {
		catalog[store.RubyGemsReleaseKey(entry.Tuple(name))] = entry
	}
	metadata, err := json.Marshal(catalog, json.Deterministic(true))
	if err != nil || int64(len(metadata)) > 16<<20 {
		return "upstream_metadata_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return "upstream_transfer_failure"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.RubyGemsProxyCatalogMedia, metadata
	return ""
}

// stageRubyGemsProxyArchive stores the archive under the advertised digest
// and inspects it with the hosted rules. Different bytes fail the fill; the
// store then checks the inspected specification against the info line.
func (s *Server) stageRubyGemsProxyArchive(ctx context.Context, i store.Identity, repo store.Repository, entry rubygem.InfoEntry, tuple rubygem.NameTuple, response *http.Response, result *store.RetrievalResult) string {
	if response.ContentLength > rubygem.MaxGemBytes {
		return "upstream_archive_budget"
	}
	object, err := s.Blobs.Put(ctx, i.Tenant, io.LimitReader(response.Body, rubygem.MaxGemBytes+1), entry.Checksum, response.ContentLength)
	if errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity) {
		return "upstream_integrity_failure"
	}
	if err != nil || object.Size > rubygem.MaxGemBytes {
		return "upstream_transfer_failure"
	}
	file, err := s.Blobs.OpenVerified(ctx, i.Tenant, object.Digest, object.Size)
	if err != nil {
		return "upstream_integrity_failure"
	}
	defer file.Close()
	spec, signed, err := rubygem.InspectSigned(ctx, file, object.Size)
	if err != nil || spec.Tuple() != tuple {
		return "upstream_archive_invalid"
	}
	// The proxy's signature policy decides what it caches (ADR 0218).
	signature, err := rubyGemsSignature(repo, signed, time.Now())
	switch {
	case errors.Is(err, errRubyGemsSignatureRequired):
		return "upstream_signature_required"
	case err != nil:
		return "upstream_signature_invalid"
	}
	encoded, err := json.Marshal(store.RubyGem{Spec: spec, Validated: true, Signature: signature}, json.Deterministic(true))
	if err != nil {
		return "upstream_metadata_invalid"
	}
	result.Object, result.MediaType, result.Metadata = &object, store.RubyGemsMedia, encoded
	return ""
}

// rubyGemsPublished reads when the upstream published a release from the
// versions API that rubygems.org serves (api/v1/versions/NAME.json), for the
// published maturity clock (ADR 0173). An upstream without the API, or that
// does not list the release, states no time, and the stored time applies.
func (s *Server) rubyGemsPublished(ctx context.Context, endpoint *upstream.Endpoint, tuple rubygem.NameTuple) *time.Time {
	response, err := endpoint.Get(ctx, "api/v1/versions/"+tuple.Name+".json", nil)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	limit := min(s.NativeMetadataBytes, 8<<20)
	if response.StatusCode != http.StatusOK || !cargoIdentityEncoding(response) || response.ContentLength > limit {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var releases []struct {
		Number   string `json:"number"`
		Platform string `json:"platform"`
		Created  string `json:"created_at"`
	}
	if err != nil || int64(len(body)) > limit || json.Unmarshal(body, &releases) != nil {
		return nil
	}
	for _, release := range releases {
		if release.Number != tuple.Version || release.Platform != tuple.PlatformName() {
			continue
		}
		published, err := time.Parse(time.RFC3339Nano, release.Created)
		if err != nil || published.Year() < 2000 {
			return nil
		}
		published = published.UTC()
		return &published
	}
	return nil
}

// rubyGemsThroughGroup records the group a proxy member serves a release
// through, so the group's policy applies as well as the proxy's.
func rubyGemsThroughGroup(ctx context.Context, resolved *resolvedArtifact) {
	if via, ok := ctx.Value(rubyGemsGroupVia{}).(store.Repository); ok {
		resolved.groups = append(resolved.groups, via.Name)
		if resolved.groupRevisions == nil {
			resolved.groupRevisions = map[string]int64{}
		}
		resolved.groupRevisions[via.Name] = via.SourceRevision
	}
}
