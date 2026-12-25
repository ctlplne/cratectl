// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/Masterminds/semver/v3"
)

// swiftProxyDocumentBytes bounds one remote release list or release
// metadata document.
const swiftProxyDocumentBytes = 4 << 20

var swiftChecksum = regexp.MustCompile(`^[0-9a-f]{64}$`)

// swiftProxyVersions lists the remote's releases of one package under current
// policy (ADR 0104). A listing withdraws a release while its cached archive
// is denied or deleted, its fill failed within the retry window, or it never
// verified. Under review, and while the remote is down and the catalog is
// served stale, it lists only cached releases the caller may consume, so a
// client never picks a release the proxy cannot serve. Otherwise
// (a release read) only denial and deletion withdraw a release, so a direct
// request retries a fill that did not verify.
func (s *Server) swiftProxyVersions(ctx context.Context, i store.Identity, repo store.Repository, id swiftpkg.Identity, force, listing bool) ([]string, error) {
	catalog, err := s.resolveProxy(ctx, i, repo, store.SwiftProxyCatalogPath(id), force)
	if err != nil {
		return nil, err
	}
	listed, err := store.DecodeSwiftProxyCatalog(catalog.artifact, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdrawn, err := s.DB.SwiftProxyWithdrawn(ctx, i, repo.Name, id, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	withdraws := withdrawn.Withdrawn
	if !listing {
		withdraws = func(p string) bool { return withdrawn.Policy[p] }
	}
	var allowed map[string]bool
	if listing && (repo.RequireReview || catalog.cache == "stale") {
		entries, err := s.DB.SwiftReleases(ctx, i, repo.Name, id, s.NativeVersionLimit, repo.RequireReview)
		if err != nil {
			return nil, err
		}
		allowed = map[string]bool{}
		for _, e := range entries {
			allowed[e.Version] = true
		}
	}
	var visible []string
	for _, v := range listed.Versions {
		if !withdraws(swiftpkg.ArchivePath(id, v)) && (allowed == nil || allowed[v]) {
			visible = append(visible, v)
		}
	}
	return visible, nil
}

// swiftProxyRelease fills one remote release the catalog offers, then reads
// it through the shared resolution path as a hosted release is read.
func (s *Server) swiftProxyRelease(ctx context.Context, i store.Identity, repo store.Repository, id swiftpkg.Identity, version string, force bool) (resolvedArtifact, error) {
	listed, err := s.swiftProxyVersions(ctx, i, repo, id, force, false)
	if err != nil {
		return resolvedArtifact{}, err
	}
	if !slices.Contains(listed, version) {
		// A denied or deleted cached release answers as a hosted one does.
		if _, err := s.DB.Artifact(ctx, i, repo.Name, swiftpkg.ArchivePath(id, version)); errors.Is(err, store.ErrDenied) {
			return resolvedArtifact{}, err
		}
		return resolvedArtifact{}, store.ErrNotFound
	}
	return s.resolveProxy(ctx, i, repo, swiftpkg.ArchivePath(id, version), force)
}

func (s *Server) fillSwiftProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	result := s.fetchSwiftProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// swiftRemote is one fill's view of the remote registry.
type swiftRemote struct {
	s        *Server
	i        store.Identity
	repo     store.Repository
	endpoint *upstream.Endpoint
}

func (s *Server) fetchSwiftProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	if id, ok := store.ParseSwiftProxyCatalogPath(lease.Path); ok {
		t, failure := s.swiftRemote(i, repo)
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		defer t.endpoint.Close()
		return t.releases(ctx, lease, id)
	}
	id, version, ok := swiftpkg.ParseArchivePath(lease.Path)
	if !ok {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	// A cached release is verified bytes and never changes: a refresh keeps
	// it without asking the remote, so a remote that later serves other bytes
	// for the version can neither replace nor withdraw it.
	if cached, err := s.DB.SwiftProxyCached(ctx, i, repo.Name, lease.Path); err == nil {
		return store.RetrievalResult{Status: http.StatusOK, Object: &blob.Object{Digest: cached.Digest, Size: cached.Size}, MediaType: cached.MediaType,
			Metadata: cached.Metadata, FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.RetrievalResult{Failure: "upstream_swift_binding_changed"}
	}
	t, failure := s.swiftRemote(i, repo)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer t.endpoint.Close()
	return t.release(ctx, lease, id, version)
}

func (s *Server) swiftRemote(i store.Identity, repo store.Repository) (swiftRemote, string) {
	credential, err := s.credential(i.Tenant, *repo.Settings.Upstream)
	if err != nil {
		return swiftRemote{}, "upstream_credential_authority"
	}
	endpoint, err := upstream.New(*repo.Settings.Upstream, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		return swiftRemote{}, "upstream_authority_failure"
	}
	return swiftRemote{s: s, i: i, repo: repo, endpoint: endpoint}, ""
}

// get asks the remote for one registry resource. A 404 is returned for the
// caller to record; other refusals become failures.
func (t swiftRemote) get(ctx context.Context, p, accept string) (*http.Response, string) {
	response, err := t.endpoint.Get(ctx, p, http.Header{"Accept": {accept}})
	if err != nil {
		return nil, cargoTransportFailure(err)
	}
	switch {
	case response.StatusCode == http.StatusOK && !cargoIdentityEncoding(response):
		response.Body.Close()
		return nil, "unexpected_upstream_encoding"
	case response.StatusCode == http.StatusOK || response.StatusCode == http.StatusNotFound:
		return response, ""
	}
	response.Body.Close()
	if response.StatusCode >= 500 {
		return nil, "transient_upstream_failure"
	}
	return nil, "upstream_rejected_request"
}

// policy reads the cache lifetimes of a successful response.
func (t swiftRemote) policy(response *http.Response, lease store.Retrieval) (store.RetrievalResult, bool) {
	result := store.RetrievalResult{Status: http.StatusOK}
	var err error
	result.FreshSeconds, result.StaleSeconds, err = cachePolicy(response.Header, t.repo, lease, http.StatusOK)
	if err != nil {
		return store.RetrievalResult{Status: response.StatusCode, Failure: "upstream_cache_policy_failure"}, false
	}
	return result, true
}

func (t swiftRemote) negative(response *http.Response, lease store.Retrieval) store.RetrievalResult {
	repo := t.repo
	repo.Settings.Cache.FreshSeconds = repo.Settings.Cache.NegativeSeconds
	result := store.RetrievalResult{Status: http.StatusNotFound}
	result.FreshSeconds, _, _ = cachePolicy(response.Header, repo, lease, http.StatusNotFound)
	return result
}

func (t swiftRemote) document(response *http.Response, into any) string {
	body, err := io.ReadAll(io.LimitReader(response.Body, swiftProxyDocumentBytes+1))
	if err != nil || len(body) > swiftProxyDocumentBytes {
		return "upstream_metadata_budget"
	}
	if json.Unmarshal(body, into) != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}

// releases keeps the remote's available releases of one package: strict
// SemVer versions without a problem, newest first.
func (t swiftRemote) releases(ctx context.Context, lease store.Retrieval, id swiftpkg.Identity) store.RetrievalResult {
	response, failure := t.get(ctx, id.Scope+"/"+id.Name, swiftJSON)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		return result
	}
	var remote struct {
		Releases map[string]struct {
			Problem jsontext.Value `json:"problem"`
		} `json:"releases"`
	}
	if failure := t.document(response, &remote); failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	var c store.SwiftProxyCatalog
	for version, release := range remote.Releases {
		if !swiftpkg.ValidVersion(version) || len(release.Problem) > 0 && string(release.Problem) != "null" {
			continue
		}
		if len(c.Versions) == t.s.NativeVersionLimit {
			return store.RetrievalResult{Failure: "upstream_metadata_budget"}
		}
		c.Versions = append(c.Versions, version)
	}
	slices.SortFunc(c.Versions, func(a, b string) int {
		left, _ := semver.StrictNewVersion(a)
		right, _ := semver.StrictNewVersion(b)
		return cmp.Or(right.Compare(left), cmp.Compare(a, b))
	})
	metadata, err := json.Marshal(c, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.SwiftProxyCatalogMedia, metadata
	return result
}

// release fills one release as a publication is accepted: the remote's
// release metadata names the source archive's checksum, the archive must
// have exactly those bytes, and it is inspected with the publication rules.
// A signed release is cached only when the proxy's signature policy names
// roots its archive and manifests verify under, by one signer; without
// roots it is refused rather than served unverified.
func (t swiftRemote) release(ctx context.Context, lease store.Retrieval, id swiftpkg.Identity, version string) store.RetrievalResult {
	response, failure := t.get(ctx, id.Scope+"/"+id.Name+"/"+version, swiftJSON)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	if response.StatusCode == http.StatusNotFound {
		response.Body.Close()
		return t.negative(response, lease)
	}
	var described struct {
		ID        string `json:"id"`
		Version   string `json:"version"`
		Resources []struct {
			Name     string         `json:"name"`
			Type     string         `json:"type"`
			Checksum string         `json:"checksum"`
			Signing  jsontext.Value `json:"signing"`
		} `json:"resources"`
		Metadata jsontext.Value `json:"metadata"`
	}
	failure = t.document(response, &described)
	response.Body.Close()
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	scope, name, split := strings.Cut(described.ID, ".")
	remote, valid := swiftpkg.ParseIdentity(scope, name)
	var checksum string
	var archiveSignature []byte
	policy := t.repo.Settings.SignaturePolicy
	for _, resource := range described.Resources {
		if resource.Name != "source-archive" {
			continue
		}
		if checksum != "" || resource.Type != "application/zip" || !swiftChecksum.MatchString(resource.Checksum) {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		if len(resource.Signing) > 0 && string(resource.Signing) != "null" {
			if policy == nil || len(policy.SwiftCertificates) == 0 {
				return store.RetrievalResult{Failure: "upstream_swift_signature_untrusted"}
			}
			var signing struct {
				Signature string `json:"signatureBase64Encoded"`
				Format    string `json:"signatureFormat"`
			}
			if json.Unmarshal(resource.Signing, &signing) != nil || signing.Format != swiftpkg.SignatureFormat || len(signing.Signature) > base64.StdEncoding.EncodedLen(crypt.MaxCMSBytes) {
				return store.RetrievalResult{Failure: "upstream_swift_signature_invalid"}
			}
			raw, err := base64.StdEncoding.DecodeString(signing.Signature)
			if err != nil || len(raw) == 0 {
				return store.RetrievalResult{Failure: "upstream_swift_signature_invalid"}
			}
			archiveSignature = raw
		}
		checksum = resource.Checksum
	}
	if !split || !valid || remote.Key() != id.Key() || described.Version != version || checksum == "" {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	// Publisher metadata is kept only when it passes the publication rules;
	// otherwise the release is served without it.
	var publisher *swiftpkg.Metadata
	if len(described.Metadata) > 0 && string(described.Metadata) != "null" {
		if parsed, err := swiftpkg.ParseMetadata(described.Metadata); err == nil {
			publisher = &parsed
		}
	}
	archive, failure := t.get(ctx, id.Scope+"/"+id.Name+"/"+version+".zip", "application/vnd.swift.registry.v1+zip")
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer archive.Body.Close()
	if archive.StatusCode == http.StatusNotFound {
		return store.RetrievalResult{Failure: "upstream_rejected_request"}
	}
	result, ok := t.policy(archive, lease)
	if !ok {
		return result
	}
	if archive.ContentLength > swiftpkg.MaxArchiveBytes {
		return store.RetrievalResult{Failure: "upstream_archive_budget"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, io.LimitReader(archive.Body, swiftpkg.MaxArchiveBytes+1), checksum, archive.ContentLength)
	switch {
	case errors.Is(err, blob.ErrDigest) || errors.Is(err, blob.ErrIntegrity):
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	case err != nil || object.Size > swiftpkg.MaxArchiveBytes:
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	file, err := t.s.Blobs.OpenVerified(ctx, t.i.Tenant, object.Digest, object.Size)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	manifests, err := swiftpkg.Inspect(ctx, file, object.Size)
	file.Close()
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_archive_invalid"}
	}
	var signature *store.SwiftSignature
	if archiveSignature != nil {
		now := time.Now().UTC()
		signer, err := crypt.VerifyDetachedCMS(archiveSignature, object.Digest, policy.SwiftCertificates, now)
		if err != nil || !swiftManifestsSignedBy(manifests, policy.SwiftCertificates, now, signer.Fingerprint) {
			return store.RetrievalResult{Failure: "upstream_swift_signature_invalid"}
		}
		signature = &store.SwiftSignature{Format: swiftpkg.SignatureFormat, Archive: archiveSignature, Signer: signer.Subject, Fingerprint: signer.Fingerprint, VerifiedAt: now}
	}
	metadata, err := json.Marshal(store.SwiftRelease{ID: described.ID, Version: version, Manifests: manifests, Metadata: publisher, Validated: true, Signature: signature}, json.Deterministic(true))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.SwiftMedia, metadata
	return result
}
