// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/skills"
	"ctlplne.dev/cratectl/internal/store"
)

const (
	skillsProxyDocumentBytes = 4 << 20
	skillsProxyVersionPages  = 10
)

// skillsProxyEntries lists the versions a Skills proxy offers for one slug
// (ADR 0158): those of the admitted upstream catalog that are not withdrawn
// by a local denial or deletion, or by a fill that failed or found nothing
// within the retry window. Under review, and while the catalog is served
// stale, only cached and consumable versions are offered, so a client never
// picks a version the proxy cannot serve. A cached version carries its
// fingerprint, so clawhub update recognizes it. The catalog's cache outcome
// (hit, revalidated, stale and so on) is returned for the response that
// renders it.
func (s *Server) skillsProxyEntries(ctx context.Context, i store.Identity, repo store.Repository, slug string, force bool) ([]store.SkillsEntry, string, error) {
	if !skills.ValidSlug(slug) {
		return nil, "", store.ErrNotFound
	}
	resolved, err := s.resolveProxy(ctx, i, repo, store.SkillsProxyCatalogPath(slug), force)
	if err != nil {
		return nil, "", err
	}
	catalog, err := store.DecodeSkillsProxyCatalog(resolved.artifact)
	if err != nil {
		return nil, "", err
	}
	withdrawn, err := s.DB.SkillsProxyWithdrawn(ctx, i, repo.Name, slug, s.NativeVersionLimit)
	if err != nil {
		return nil, "", err
	}
	cached, err := s.DB.SkillsProxyConsumable(ctx, i, repo.Name, slug, s.NativeVersionLimit)
	if err != nil {
		return nil, "", err
	}
	entries := []store.SkillsEntry{}
	for version := range catalog.Versions {
		if withdrawn.Withdrawn(skills.PackagePath(slug, version)) {
			continue
		}
		if held, ok := cached[version]; ok {
			// Tags follow the current catalog, not the one the ZIP was
			// cached under.
			current, _ := catalog.Entry(version)
			held.Version.Tags = current.Tags
			entries = append(entries, held)
			continue
		}
		if repo.RequireReview || resolved.cache == "stale" {
			continue
		}
		v, _ := catalog.Entry(version)
		entries = append(entries, store.SkillsEntry{Version: v})
	}
	if len(entries) == 0 {
		return nil, resolved.cache, store.ErrNotFound
	}
	return entries, resolved.cache, nil
}

// skillsProxyCatalogEntries lists the versions of every catalog the proxy
// holds, for search and browsing, without asking the remote.
func (s *Server) skillsProxyCatalogEntries(ctx context.Context, i store.Identity, repo store.Repository) ([]store.SkillsEntry, error) {
	catalogs, err := s.DB.SkillsProxyCatalogs(ctx, i, repo.Name, s.NativeVersionLimit)
	if err != nil {
		return nil, err
	}
	entries := []store.SkillsEntry{}
	for _, catalog := range catalogs {
		withdrawn, err := s.DB.SkillsProxyWithdrawn(ctx, i, repo.Name, catalog.Slug, s.NativeVersionLimit)
		if err != nil {
			return nil, err
		}
		for version := range catalog.Versions {
			if withdrawn.Withdrawn(skills.PackagePath(catalog.Slug, version)) {
				continue
			}
			v, _ := catalog.Entry(version)
			entries = append(entries, store.SkillsEntry{Version: v})
		}
	}
	return entries, nil
}

// skillsProxyFile fills a version the catalog offers, then reads it through
// the shared resolution path, so lifecycle, review and policy apply.
func (s *Server) skillsProxyFile(ctx context.Context, i store.Identity, repo store.Repository, slug, version string, force bool) (resolvedArtifact, error) {
	entries, _, err := s.skillsProxyEntries(ctx, i, repo, slug, force)
	if err != nil {
		return resolvedArtifact{}, err
	}
	path := skills.PackagePath(slug, version)
	offered := false
	for _, e := range entries {
		offered = offered || e.Version.Version == version
	}
	if !offered {
		// A denied or deleted cached version answers as a hosted one does.
		if _, err := s.DB.Artifact(ctx, i, repo.Name, path); errors.Is(err, store.ErrDenied) {
			return resolvedArtifact{}, err
		}
		return resolvedArtifact{}, store.ErrNotFound
	}
	return s.resolveProxy(ctx, i, repo, path, force)
}

func (s *Server) fillSkillsProxy(parent context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	result := s.fetchSkillsProxy(ctx, i, repo, lease)
	if ctx.Err() == nil {
		return s.DB.CompleteRetrieval(ctx, i, lease, result)
	}
	complete, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	return s.DB.CompleteRetrieval(complete, i, lease, store.RetrievalResult{Failure: "retrieval_cancelled"})
}

// skillsRemote is one fill's view of the remote ClawHub registry; it reuses
// the request, cache-policy and negative-answer rules of a Swift remote.
type skillsRemote struct{ swiftRemote }

func (s *Server) fetchSkillsProxy(ctx context.Context, i store.Identity, repo store.Repository, lease store.Retrieval) store.RetrievalResult {
	if repo.Settings.Upstream == nil {
		return store.RetrievalResult{Failure: "upstream_authority_failure"}
	}
	slug, catalog := store.ParseSkillsProxyCatalogPath(lease.Path)
	var version string
	if !catalog {
		var ok bool
		if slug, version, ok = skills.ParsePackagePath(lease.Path); !ok {
			return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
		}
		// A cached version is verified bytes and never changes: a refresh
		// keeps it without asking the remote.
		if cached, err := s.DB.SkillsProxyCached(ctx, i, repo.Name, lease.Path); err == nil {
			return store.RetrievalResult{Status: http.StatusOK, Object: &blob.Object{Digest: cached.Digest, Size: cached.Size}, MediaType: cached.MediaType,
				Metadata: cached.Metadata, FreshSeconds: repo.Settings.Cache.FreshSeconds, StaleSeconds: repo.Settings.Cache.StaleSeconds}
		} else if !errors.Is(err, store.ErrNotFound) {
			return store.RetrievalResult{Failure: "upstream_skills_binding_changed"}
		}
	}
	remote, failure := s.swiftRemote(i, repo)
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	defer remote.endpoint.Close()
	t := skillsRemote{remote}
	if catalog {
		return t.catalog(ctx, lease, slug)
	}
	return t.archive(ctx, lease, slug, version)
}

// query asks the remote for one resource with a bounded query. A 404 is
// returned for the caller to record; other refusals become failures.
func (t skillsRemote) query(ctx context.Context, p string, query url.Values) (*http.Response, string) {
	response, err := t.endpoint.GetQuery(ctx, p, query)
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

func skillsDocument(response *http.Response, into any) string {
	body, err := io.ReadAll(io.LimitReader(response.Body, skillsProxyDocumentBytes+1))
	if err != nil || len(body) > skillsProxyDocumentBytes {
		return "upstream_metadata_budget"
	}
	if json.Unmarshal(body, into) != nil {
		return "upstream_metadata_invalid"
	}
	return ""
}

// catalog admits one remote skill: its display name, owner and tags, and
// its versions read page by page, each a strict semantic version with a
// publication time.
func (t skillsRemote) catalog(ctx context.Context, lease store.Retrieval, slug string) store.RetrievalResult {
	response, failure := t.get(ctx, "api/v1/skills/"+slug, "application/json")
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	if response.StatusCode == http.StatusNotFound {
		response.Body.Close()
		return t.negative(response, lease)
	}
	result, ok := t.policy(response, lease)
	if !ok {
		response.Body.Close()
		return result
	}
	var detail struct {
		Skill *struct {
			Slug        string `json:"slug"`
			DisplayName string `json:"displayName"`
			Summary     string `json:"summary"`
			Tags        any    `json:"tags"`
		} `json:"skill"`
		LatestVersion *struct {
			Version string `json:"version"`
		} `json:"latestVersion"`
		Owner *struct {
			Handle string `json:"handle"`
		} `json:"owner"`
	}
	failure = skillsDocument(response, &detail)
	response.Body.Close()
	if failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	if detail.Skill == nil || detail.Skill.Slug != slug {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	catalog := store.SkillsProxyCatalog{Slug: slug, DisplayName: strings.TrimSpace(detail.Skill.DisplayName), Summary: detail.Skill.Summary, Owner: "upstream",
		Tags: map[string]string{}, Versions: map[string]store.SkillsProxyVersion{}}
	if len(catalog.Summary) > 1024 {
		catalog.Summary = catalog.Summary[:1024]
	}
	if detail.Owner != nil && store.Name.MatchString(strings.ToLower(detail.Owner.Handle)) {
		catalog.Owner = detail.Owner.Handle
	}
	if catalog.DisplayName == "" || len(catalog.DisplayName) > 256 {
		catalog.DisplayName = slug
	}
	cursor := ""
	for page := 0; page < skillsProxyVersionPages; page++ {
		query := url.Values{"limit": {"200"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		response, failure := t.query(ctx, "api/v1/skills/"+slug+"/versions", query)
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		if response.StatusCode == http.StatusNotFound {
			response.Body.Close()
			return t.negative(response, lease)
		}
		var listing struct {
			Items []struct {
				Version   string `json:"version"`
				CreatedAt int64  `json:"createdAt"`
				Changelog string `json:"changelog"`
			} `json:"items"`
			NextCursor *string `json:"nextCursor"`
		}
		failure = skillsDocument(response, &listing)
		response.Body.Close()
		if failure != "" {
			return store.RetrievalResult{Failure: failure}
		}
		for _, item := range listing.Items {
			if skills.ValidVersion(item.Version) && item.CreatedAt > 0 && len(item.Changelog) <= 64<<10 && len(catalog.Versions) < store.SkillsProxyCatalogVersions {
				catalog.Versions[item.Version] = store.SkillsProxyVersion{Published: item.CreatedAt, Changelog: item.Changelog}
			}
		}
		if listing.NextCursor == nil || *listing.NextCursor == "" || len(catalog.Versions) >= store.SkillsProxyCatalogVersions {
			break
		}
		cursor = *listing.NextCursor
	}
	if len(catalog.Versions) == 0 {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	if tags, ok := detail.Skill.Tags.(map[string]any); ok {
		for tag, named := range tags {
			version, _ := named.(string)
			if _, listed := catalog.Versions[version]; listed && store.Name.MatchString(tag) && len(catalog.Tags) < 32 {
				catalog.Tags[tag] = version
			}
		}
	}
	if _, set := catalog.Tags["latest"]; !set && detail.LatestVersion != nil {
		if _, listed := catalog.Versions[detail.LatestVersion.Version]; listed {
			catalog.Tags["latest"] = detail.LatestVersion.Version
		}
	}
	metadata, err := json.Marshal(catalog)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, bytes.NewReader(metadata), "", int64(len(metadata)))
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.SkillsProxyCatalogMedia, metadata
	return result
}

// archive fills one version the catalog offers: a bounded ZIP inspected as
// a published one is. Where the remote states the version's fingerprint or
// file digests, the ZIP must match them.
func (t skillsRemote) archive(ctx context.Context, lease store.Retrieval, slug, version string) store.RetrievalResult {
	held, err := t.s.DB.NativeCatalogArtifact(ctx, t.i, t.repo.Name, slug, store.SkillsFormat, store.SkillsProxyCatalogMedia)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_skills_catalog_unavailable"}
	}
	catalog, err := store.DecodeSkillsProxyCatalog(held)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_skills_catalog_unavailable"}
	}
	v, listed := catalog.Entry(version)
	if !listed {
		return store.RetrievalResult{Failure: "upstream_skills_version_unlisted"}
	}
	response, failure := t.download(ctx, slug, version)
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
	if response.ContentLength > skills.MaxPackageBytes {
		return store.RetrievalResult{Failure: "upstream_archive_budget"}
	}
	object, err := t.s.Blobs.Put(ctx, t.i.Tenant, io.LimitReader(response.Body, skills.MaxPackageBytes+1), "", response.ContentLength)
	if err != nil || object.Size > skills.MaxPackageBytes {
		return store.RetrievalResult{Failure: "upstream_transfer_failure"}
	}
	file, err := t.s.Blobs.OpenVerified(ctx, t.i.Tenant, object.Digest, object.Size)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_integrity_failure"}
	}
	files, manifest, err := skills.Inspect(ctx, file, object.Size)
	var metaSlug, metaVersion string
	var meta bool
	if err == nil {
		metaSlug, metaVersion, meta, err = skills.RegistryMeta(ctx, file, object.Size)
	}
	file.Close()
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_archive_invalid"}
	}
	// A registry's own metadata file (clawhub.ai adds _meta.json to each
	// download) is accepted beside the stated files only when it names this
	// slug and version.
	registryMeta := meta && metaSlug == slug && metaVersion == version
	if meta && !registryMeta {
		return store.RetrievalResult{Failure: "upstream_skills_fingerprint_mismatch"}
	}
	// The version's files, and so its fingerprint, are the published ones.
	published := files
	if registryMeta {
		published = slices.DeleteFunc(slices.Clone(files), func(f skills.File) bool { return f.Path == skills.RegistryMetaFile })
	}
	fingerprint := skills.Fingerprint(published)
	if failure := t.matchStated(ctx, slug, version, fingerprint, published); failure != "" {
		return store.RetrievalResult{Failure: failure}
	}
	v.Fingerprint, v.Files, v.Manifest, v.Validated = fingerprint, len(published), manifest, true
	if v.Summary == "" {
		v.Summary = manifest.Description
		if len(v.Summary) > 1024 {
			v.Summary = v.Summary[:1024]
		}
	}
	metadata, err := json.Marshal(v)
	if err != nil {
		return store.RetrievalResult{Failure: "upstream_metadata_invalid"}
	}
	result.Object, result.MediaType, result.Metadata = &object, store.SkillsPackageMedia, metadata
	return result
}

// matchStated compares the ZIP with what the remote states about the
// version: a fingerprint, or a list of files with their SHA-256. A remote
// that states neither is trusted to its configured authority.
func (t skillsRemote) matchStated(ctx context.Context, slug, version, fingerprint string, files []skills.File) string {
	response, failure := t.get(ctx, "api/v1/skills/"+slug+"/versions/"+version, "application/json")
	if failure != "" {
		return failure
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return "upstream_skills_version_unlisted"
	}
	var stated struct {
		Fingerprint string `json:"fingerprint"`
		Version     struct {
			Files any `json:"files"`
		} `json:"version"`
	}
	if failure := skillsDocument(response, &stated); failure != "" {
		return failure
	}
	if stated.Fingerprint != "" && stated.Fingerprint != fingerprint {
		return "upstream_skills_fingerprint_mismatch"
	}
	listed, ok := stated.Version.Files.([]any)
	if !ok {
		return ""
	}
	digests := map[string]string{}
	for _, f := range files {
		digests[f.Path] = f.SHA256
	}
	for _, item := range listed {
		entry, _ := item.(map[string]any)
		path, _ := entry["path"].(string)
		sum, _ := entry["sha256"].(string)
		if path == "" || sum == "" {
			return ""
		}
		if digests[path] != strings.ToLower(sum) {
			return "upstream_skills_fingerprint_mismatch"
		}
		delete(digests, path)
	}
	if len(digests) != 0 {
		return "upstream_skills_fingerprint_mismatch"
	}
	return ""
}

// download asks the remote for one version's archive. A remote may redirect
// the download, for example to a signed storage URL: the redirect is followed
// only to a configured download source that admits it, with that source's
// own credential, and a signed URL only to one that allows signed queries.
func (t skillsRemote) download(ctx context.Context, slug, version string) (*http.Response, string) {
	response, err := t.endpoint.GetQueryUnfollowed(ctx, "api/v1/download", url.Values{"slug": {slug}, "version": {version}})
	if err != nil {
		return nil, cargoTransportFailure(err)
	}
	if ociDeliveryRedirect(response.StatusCode) {
		endpoints, release, err := t.s.deliverySources(t.i, t.repo)
		if err != nil {
			response.Body.Close()
			return nil, "upstream_authority_failure"
		}
		if response, err = t.s.followDelivery(ctx, endpoints, response, nil); err != nil {
			release()
			return nil, cargoTransportFailure(err)
		}
		// The sources close once the caller has read the archive.
		response.Body = releasingBody{ReadCloser: response.Body, release: release}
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

// releasingBody closes the delivery sources once its body is closed.
type releasingBody struct {
	io.ReadCloser
	release func()
}

func (b releasingBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}
